//! A server session and a client session joined back to back. Both are sans-IO, so the tests
//! move their bytes between them.
#![allow(dead_code)]

#[path = "../../../justvnc-client/tests/common/mod.rs"]
pub mod client;

use justvnc_client::{ClientConfig, ClientSession, Event as ClientEvent, Host};
use justvnc_server::{Error, Event, Framebuffer, PixelFormat, Rect, ServerConfig, ServerSession};

pub const XRGB: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    true_colour: true,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 16,
    green_shift: 8,
    blue_shift: 0,
};

/// The rectangles of `events`, in order.
pub fn rectangles(events: &[ClientEvent]) -> Vec<Rect> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Rectangle(r) => Some(r.rect),
            _ => None,
        })
        .collect()
}

pub struct Pair<F> {
    pub server: ServerSession,
    pub client: ClientSession,
    pub pattern: F,
    pub password: Option<&'static [u8]>,
    pub server_error: Option<Error>,
    pub client_error: Option<justvnc_client::Error>,
    pub server_events: Vec<Event>,
    pub client_sent: Vec<u8>,
    client_events: Vec<ClientEvent>,
    /// How many bytes at a time the server is fed.
    pub chunk: usize,
    /// Whether a login is decided as soon as it is reported.
    pub decides: bool,
}

impl<F: Framebuffer + Default> Pair<F> {
    pub fn new(server: ServerConfig, client: ClientConfig) -> Self {
        Self::with(server, client, F::default())
    }
}

impl<F: Framebuffer> Pair<F> {
    pub fn with(server: ServerConfig, client: ClientConfig, pattern: F) -> Self {
        let host = Host {
            tls: true,
            server_keys: true,
        };
        Self {
            server: ServerSession::with_challenge(server, [0x5a; 16]),
            client: ClientSession::with_host(client, host),
            pattern,
            password: None,
            server_error: None,
            client_error: None,
            server_events: Vec::new(),
            client_sent: Vec::new(),
            client_events: Vec::new(),
            chunk: usize::MAX,
            decides: true,
        }
    }

    /// Moves bytes both ways until neither side has anything to send, deciding every login with
    /// `self.password`. TLS is left out: each side is told that it is up, and the bytes go as they
    /// are.
    pub fn pump(&mut self) {
        loop {
            let mut moved = false;
            while let Some(bytes) = self.server.poll_transmit() {
                moved = true;
                if self.client_error.is_none() {
                    self.client_error = self.client.receive(&bytes).err();
                }
            }
            while let Some(bytes) = self.client.poll_transmit() {
                moved = true;
                self.client_sent.extend(&bytes);
                for part in bytes.chunks(self.chunk) {
                    if self.server_error.is_none() {
                        self.server_error = self.server.receive(part, &mut self.pattern).err();
                    }
                }
            }
            moved |= self.answer_client_events();
            while let Some(event) = self.server.poll_event() {
                moved = true;
                match &event {
                    Event::Authenticate(_) if !self.decides => {}
                    Event::Authenticate(credentials) => {
                        if credentials.matches_password(self.password.unwrap_or_default()) {
                            self.server_error = self.server.accept(&mut self.pattern).err();
                        } else {
                            self.server.reject("Authentication failure");
                        }
                    }
                    Event::StartTls => {
                        let before_tls = self.server.poll_transmit().unwrap();
                        self.client.receive(&before_tls).unwrap();
                        self.answer_client_events();
                        self.server_error = self.server.tls_started(&mut self.pattern).err();
                    }
                    Event::Connected { .. } => {}
                }
                self.server_events.push(event);
            }
            if !moved {
                return;
            }
        }
    }

    fn answer_client_events(&mut self) -> bool {
        let known = self.client_events.len();
        while let Ok(Some(event)) = self.client.poll_event() {
            match &event {
                ClientEvent::StartTls => self.client.tls_started(),
                #[cfg(feature = "rsa-aes")]
                ClientEvent::ServerKey(_) => self.client.accept_server_key_with(
                    client::rsa_aes::client_key(),
                    &mut client::rsa_aes::FixedRng::starting_with(b"client"),
                ),
                #[cfg(not(feature = "rsa-aes"))]
                ClientEvent::ServerKey(_) => self.client.accept_server_key(),
                _ => {}
            }
            self.client_events.push(event);
        }
        self.client_events.len() > known
    }

    pub fn client_events(&mut self) -> Vec<ClientEvent> {
        std::mem::take(&mut self.client_events)
    }
}
