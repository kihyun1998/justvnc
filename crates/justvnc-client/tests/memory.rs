//! What a session holds before its host takes an event. This file has one test, because it counts
//! every allocation of its process.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{drain_events, handshake_of_size};
use flate2::{Compress, Compression, FlushCompress};
use justvnc_client::{ClientConfig, ClientSession, Event};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` as it came. `realloc` and `alloc_zeroed` are the trait's own,
// which call these two.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(held, Ordering::Relaxed);
        // SAFETY: the caller keeps `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `pointer` came from `System`, through `alloc` above.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most `work` had allocated at once, beyond what was there before it.
fn peak_of<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let result = work();
    (result, PEAK.load(Ordering::Relaxed) - before)
}

/// What the Tokio driver reads at once.
const ONE_READ: usize = 64 * 1024;

/// One FramebufferUpdate of as many rectangles as fit one read, each as large as the screen.
fn update_of(
    width: u16,
    height: u16,
    encoding: u8,
    mut data: impl FnMut() -> Vec<u8>,
) -> (Vec<u8>, usize) {
    let mut rectangles = Vec::new();
    let mut count = 0u16;
    loop {
        let data = data();
        if 4 + rectangles.len() + 12 + data.len() > ONE_READ {
            break;
        }
        rectangles.extend([0; 4]);
        rectangles.extend(width.to_be_bytes());
        rectangles.extend(height.to_be_bytes());
        rectangles.extend([0, 0, 0, encoding]);
        rectangles.extend(data);
        count += 1;
    }
    let header = [&[0, 0][..], &count.to_be_bytes()].concat();
    ([header, rectangles].concat(), usize::from(count))
}

/// A Tight fill: its compression-control byte and one TPIXEL.
fn fill() -> Vec<u8> {
    vec![0x80, 1, 2, 3]
}

/// ZRLE data for a 2048x64 rectangle: 32 tiles, each solid (subencoding 1 and one CPIXEL), on the
/// zlib stream every rectangle continues.
fn solid_tiles(stream: &mut Compress) -> Vec<u8> {
    let tiles = [1, 1, 2, 3].repeat(32);
    let mut zlib = Vec::with_capacity(1024);
    stream
        .compress_vec(&tiles, &mut zlib, FlushCompress::Sync)
        .unwrap();
    [&(zlib.len() as u32).to_be_bytes()[..], &zlib].concat()
}

#[test]
fn holds_what_one_read_brought_and_not_what_it_decodes_to() {
    let mut stream = Compress::new(Compression::best(), true);
    let cases = [
        ("fills 8192 wide", 8192, 4, update_of(8192, 4, 7, fill)),
        ("fills 2048 wide", 2048, 4, update_of(2048, 4, 7, fill)),
        (
            "ZRLE solid tiles",
            2048,
            64,
            update_of(2048, 64, 16, || solid_tiles(&mut stream)),
        ),
    ];
    for (name, width, height, (update, count)) in cases {
        let decoded = usize::from(width) * usize::from(height) * 4;
        assert!(count * decoded > 100_000_000, "{name}: {count} rectangles");
        let mut session = ClientSession::new(ClientConfig::default());
        session.receive(&handshake_of_size(width, height)).unwrap();
        drain_events(&mut session);

        let (received, held) = peak_of(|| session.receive(&update));

        assert_eq!(received, Ok(()), "{name}");
        assert!(
            held < 32 * ONE_READ,
            "{name}: {held} bytes for {count} rectangles"
        );
        assert_eq!(session.poll_event(), Ok(Some(Event::UpdateStarted)));
        for _ in 0..3 {
            let (event, taken) = peak_of(|| session.poll_event());
            let Ok(Some(Event::Rectangle(rectangle))) = event else {
                panic!("{name}: expected a rectangle");
            };
            assert_eq!(rectangle.pixels.len(), decoded, "{name}");
            assert!(taken < 2 * decoded, "{name}: {taken} bytes for one");
        }
    }
}
