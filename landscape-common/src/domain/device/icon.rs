use std::io::Cursor;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::EnrolledDeviceConfigError;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeviceIconPreset {
    Desktop,
    Laptop,
    Smartphone,
    Tablet,
    Router,
    Switch,
    AccessPoint,
    Server,
    Nas,
    VirtualMachine,
    Container,
    Tv,
    Speaker,
    Camera,
    Appliance,
    Printer,
    Gamepad,
    #[default]
    #[serde(other)]
    Generic,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum EnrolledDeviceIcon {
    Preset {
        name: DeviceIconPreset,
    },
    /// Static PNG, without a data URL prefix. SVGs are rasterized by the uploader.
    Uploaded {
        png_base64: String,
    },
}

impl Default for EnrolledDeviceIcon {
    fn default() -> Self {
        Self::Preset { name: DeviceIconPreset::Generic }
    }
}

impl EnrolledDeviceIcon {
    pub fn validate(&self) -> Result<(), EnrolledDeviceConfigError> {
        use EnrolledDeviceConfigError::InvalidIcon;
        const MAX_BYTES: usize = 64 * 1024;
        let Self::Uploaded { png_base64 } = self else { return Ok(()) };
        if png_base64.len() > MAX_BYTES.div_ceil(3) * 4 {
            return Err(InvalidIcon);
        }
        let bytes = STANDARD.decode(png_base64).map_err(|_| InvalidIcon)?;
        if bytes.len() > MAX_BYTES {
            return Err(InvalidIcon);
        }
        let mut decoder = png::Decoder::new(Cursor::new(bytes));
        decoder.set_limits(png::Limits { bytes: 1024 * 1024 });
        decoder.set_ignore_text_chunk(true);
        decoder.set_ignore_iccp_chunk(true);
        let header = decoder.read_header_info().map_err(|_| InvalidIcon)?;
        if header.width > 128 || header.height > 128 {
            return Err(InvalidIcon);
        }
        let mut reader = decoder.read_info().map_err(|_| InvalidIcon)?;
        if reader.info().animation_control.is_some() {
            return Err(InvalidIcon);
        }
        let mut frame = vec![0; reader.output_buffer_size().ok_or(InvalidIcon)?];
        reader.next_frame(&mut frame).map_err(|_| InvalidIcon)?;
        reader.finish().map_err(|_| InvalidIcon)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_icon(width: u32) -> EnrolledDeviceIcon {
        let mut bytes = Vec::new();
        {
            let mut writer = png::Encoder::new(&mut bytes, width, 1).write_header().unwrap();
            writer.write_image_data(&vec![0; width as usize]).unwrap();
        }
        EnrolledDeviceIcon::Uploaded { png_base64: STANDARD.encode(bytes) }
    }

    #[test]
    fn icons_round_trip_as_tagged_json_and_toml() {
        for icon in [EnrolledDeviceIcon::default(), png_icon(128)] {
            icon.validate().unwrap();
            let json = serde_json::to_value(&icon).unwrap();
            assert!(json["t"].is_string());
            assert_eq!(serde_json::from_value::<EnrolledDeviceIcon>(json).unwrap(), icon);
            let toml = toml::to_string(&icon).unwrap();
            assert_eq!(toml::from_str::<EnrolledDeviceIcon>(&toml).unwrap(), icon);
        }
    }

    #[test]
    fn rejects_invalid_or_oversized_uploads() {
        assert!(png_icon(129).validate().is_err());
        for png_base64 in [
            "?".into(),
            STANDARD.encode("<svg/>"),
            STANDARD.encode(b"\x89PNG\r\n\x1a\n"),
            "A".repeat(90_000),
        ] {
            assert!(EnrolledDeviceIcon::Uploaded { png_base64 }.validate().is_err());
        }
    }
}
