use serde::{Deserialize, Deserializer, Serialize};

/// The only environment that may cross the private worker-to-child boundary.
/// It is constructed from authenticated identity, validated runtime state and
/// catalog metadata; greeter and daemon process environments are never inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionEnvironment {
    entries: Vec<(String, String)>,
}

impl<'de> Deserialize<'de> for SessionEnvironment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireEnvironment { entries: Vec<(String, String)> }
        let wire = WireEnvironment::deserialize(deserializer)?;
        Self::new(wire.entries).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SessionEnvironmentError {
    #[error("session environment contains an invalid value")]
    InvalidValue,
    #[error("session environment contains a forbidden or duplicate key")]
    InvalidKey,
}

impl SessionEnvironment {
    pub(crate) fn new(entries: Vec<(String, String)>) -> Result<Self, SessionEnvironmentError> {
        const REQUIRED: &[&str] = &["HOME", "USER", "LOGNAME", "SHELL", "PATH", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_SESSION_CLASS", "XDG_SESSION_DESKTOP", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION", "XDG_SESSION_ID", "XDG_SEAT", "XDG_VTNR"];
        const FORBIDDEN: &[&str] = &["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "PYTHONPATH", "PYTHONHOME", "PERL5LIB", "PERLLIB", "RUBYLIB", "RUBYOPT", "GCONV_PATH", "GTK_PATH", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH"];
        if entries.len() > 32 { return Err(SessionEnvironmentError::InvalidKey); }
        let mut seen = std::collections::BTreeSet::new();
        for (key, value) in &entries {
            if key.is_empty() || key.len() > 128 || value.is_empty() || value.len() > 4096
                || key.as_bytes().contains(&0) || value.as_bytes().contains(&0)
                || FORBIDDEN.contains(&key.as_str()) || !seen.insert(key.clone())
            { return Err(SessionEnvironmentError::InvalidKey); }
            let locale = key == "LANG" || key == "LANGUAGE" || key.starts_with("LC_");
            if !REQUIRED.contains(&key.as_str()) && key != "DBUS_SESSION_BUS_ADDRESS" && !locale {
                return Err(SessionEnvironmentError::InvalidKey);
            }
        }
        if !REQUIRED.iter().all(|key| seen.contains(*key)) { return Err(SessionEnvironmentError::InvalidKey); }
        Ok(Self { entries })
    }
    pub fn entries(&self) -> &[(String, String)] { &self.entries }
    pub fn value(&self, key: &str) -> Option<&str> { self.entries.iter().find_map(|(candidate, value)| (candidate == key).then_some(value.as_str())) }
    pub(crate) fn is_complete(&self) -> bool { !self.entries.is_empty() && Self::new(self.entries.clone()).is_ok() }
}
