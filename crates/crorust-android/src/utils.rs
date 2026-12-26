use anyhow::Result;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AndroidAbi {
    ArmV7a,
    Arm64V8a,
    X86,
    X86_64,
}

impl AndroidAbi {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArmV7a => "armeabi-v7a",
            Self::Arm64V8a => "arm64-v8a",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
        }
    }

    pub const fn android_abi(self) -> &'static str {
        self.as_str()
    }

    pub fn from_ndk_name(name: &str) -> Option<Self> {
        match name {
            "armeabi-v7a" | "armv7" => Some(Self::ArmV7a),
            "arm64-v8a" | "aarch64" => Some(Self::Arm64V8a),
            "x86" | "i686" => Some(Self::X86),
            "x86_64" => Some(Self::X86_64),
            _ => None,
        }
    }
}

impl std::fmt::Display for AndroidAbi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AndroidVersionCode {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl AndroidVersionCode {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn from_semver(version: &str) -> Result<Self> {
        let clean = version.split(['-', '+']).next().unwrap_or(version).trim();
        if clean.is_empty() {
            return Ok(Self::new(0, 0, 1));
        }
        let mut parts = clean.split('.');

        let major_str = parts.next().unwrap_or("0");
        let minor_str = parts.next().unwrap_or("0");
        let patch_str = parts.next().unwrap_or("0");

        let major: u32 = major_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid semver major: '{major_str}'"))?;
        let minor: u32 = minor_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid semver minor: '{minor_str}'"))?;
        let patch: u32 = patch_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid semver patch: '{patch_str}'"))?;

        Ok(Self::new(major, minor, patch))
    }

    pub const fn to_code(&self, apk_id: u8) -> u32 {
        if self.major <= 255 && self.minor <= 255 && self.patch <= 255 {
            ((apk_id as u32) << 24) | (self.major << 16) | (self.minor << 8) | self.patch
        } else {
            let maj = if self.major > 2_100 {
                2_100
            } else {
                self.major
            };
            let min = if self.minor > 999 { 999 } else { self.minor };
            let pat = if self.patch > 999 { 999 } else { self.patch };
            let base = (apk_id as u32).saturating_mul(100_000_000);
            base.saturating_add(maj.saturating_mul(1_000_000))
                .saturating_add(min.saturating_mul(1_000))
                .saturating_add(pat)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_semver_components() {
        let vc = AndroidVersionCode::from_semver("1.2.3").unwrap();
        assert_eq!(vc, AndroidVersionCode::new(1, 2, 3));
        assert_eq!(vc.to_code(1), (1 << 24) | (1 << 16) | (2 << 8) | 3);

        let pre = AndroidVersionCode::from_semver("2.5.10-beta.1+build.42").unwrap();
        assert_eq!(pre, AndroidVersionCode::new(2, 5, 10));
    }
}
