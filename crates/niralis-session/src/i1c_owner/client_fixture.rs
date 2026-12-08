#[cfg(feature = "supervisor-test-fixtures")]
impl OwnedCapture {
    #[cfg(test)]
    pub(crate) fn fixture_spawn(binary: &Path, path: &Path) -> io::Result<Self> {
        let binary = std::fs::canonicalize(binary)?;
        let mut child = Command::new(&binary)
            .arg("owner")
            .arg(path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let output = child.stdout.take().ok_or_else(rejected)?;
        let mut owner = Self {
            child,
            output,
            policy: EffectivePolicyWindow::fixture(),
            ready: Ready {
                version: 0,
                owner_pid: 0,
                address: String::new(),
                binding: [4; 32],
                verity_measure: [0; 32],
            },
            probe: None,
            selection: None,
            attempt: None,
            fixture_binary: Some(binary),
            fixture_probe_binary: None,
        };
        owner.ready = owner.receive()?;
        if owner.ready.owner_pid != owner.child.id() || owner.ready.binding != [4; 32] {
            return Err(rejected());
        }
        Ok(owner)
    }

    pub(crate) fn fixture_spawn_prepared(
        executable: &Path,
        probe_executable: &Path,
        prepared: niralis_discovery::PreparedSessionLaunch,
        binding: [u8; 32],
    ) -> io::Result<Self> {
        if !executable.is_absolute() || !probe_executable.is_absolute() || binding == [0; 32] {
            return Err(rejected());
        }
        let binary = std::fs::canonicalize(executable)?;
        let probe_binary = std::fs::canonicalize(probe_executable)?;
        let child = Command::new(&binary)
            .arg("capture")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        Self::spawn_and_handshake(
            child,
            prepared,
            binding,
            EffectivePolicyWindow::fixture(),
            Some(binary),
            Some(probe_binary),
        )
    }

    #[cfg(test)]
    pub(crate) fn fixture_policy_changed(&mut self) {
        self.policy.fixture_policy_changed();
    }
}
