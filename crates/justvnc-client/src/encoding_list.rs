use justvnc_proto::encoding;

use crate::{ClientConfig, Encoding};

#[derive(Debug, Clone)]
pub(crate) struct EncodingList {
    pub(crate) extended_clipboard: bool,
    pub(crate) extended_desktop_size: bool,
    pub(crate) qemu_extended_key_event: bool,
    pub(crate) cursor: bool,
    chosen: Vec<Encoding>,
    #[cfg(feature = "jpeg")]
    pub(crate) jpeg_quality: Option<u8>,
}

impl EncodingList {
    pub(crate) fn new(config: &ClientConfig) -> Self {
        Self {
            extended_clipboard: config.clipboard,
            extended_desktop_size: config.desktop_size_requests,
            qemu_extended_key_event: config.key_positions,
            cursor: config.cursor,
            chosen: config.encodings.clone(),
            #[cfg(feature = "jpeg")]
            jpeg_quality: config.jpeg_quality,
        }
    }

    pub(crate) fn numbers(&self) -> Vec<i32> {
        let mut numbers = vec![encoding::DESKTOP_SIZE, encoding::LAST_RECT];
        if self.extended_clipboard {
            numbers.push(encoding::EXTENDED_CLIPBOARD);
        }
        numbers.extend([encoding::FENCE, encoding::CONTINUOUS_UPDATES]);
        if self.extended_desktop_size {
            numbers.push(encoding::EXTENDED_DESKTOP_SIZE);
        }
        if self.qemu_extended_key_event {
            numbers.push(encoding::QEMU_EXTENDED_KEY_EVENT);
        }
        if self.cursor {
            numbers.extend([encoding::CURSOR_WITH_ALPHA, encoding::CURSOR]);
        }
        numbers.extend(self.chosen.iter().map(|e| e.number()));
        #[cfg(feature = "jpeg")]
        if let Some(level) = self.jpeg_quality
            && self.chosen.contains(&Encoding::Tight)
        {
            numbers.push(encoding::JPEG_QUALITY_LOWEST + i32::from(level.min(9)));
        }
        numbers
    }
}
