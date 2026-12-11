fn probe_status_is_safe(status: &str, uid: u32, gid: u32) -> bool {
    fn unique<'a>(status: &'a str, name: &str) -> Option<&'a str> {
        let mut matches = status.lines().filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key == name).then_some(value.trim())
        });
        let value = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(value)
    }
    fn all_ids(value: Option<&str>, expected: u32) -> bool {
        let Some(value) = value else {
            return false;
        };
        let fields: Vec<_> = value.split_ascii_whitespace().collect();
        fields.len() == 4
            && expected != 0
            && fields.iter().all(|v| v.parse::<u32>() == Ok(expected))
    }
    fn number(value: Option<&str>) -> Option<u32> {
        let value = value?;
        if value.split_ascii_whitespace().count() != 1 {
            return None;
        }
        value.parse().ok()
    }
    fn zero_cap(value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        !value.is_empty()
            && value.len() <= 16
            && value.bytes().all(|c| c.is_ascii_hexdigit())
            && u64::from_str_radix(value, 16) == Ok(0)
    }
    all_ids(unique(status, "Uid"), uid)
        && all_ids(unique(status, "Gid"), gid)
        && number(unique(status, "Threads")) == Some(1)
        && number(unique(status, "TracerPid")) == Some(0)
        && ["CapInh", "CapPrm", "CapEff", "CapAmb"]
            .iter()
            .all(|key| zero_cap(unique(status, key)))
}

#[cfg(test)] #[path = "cgroup_state_direct_probe_status_tests.rs"] mod cgroup_state_direct_probe_status_tests;
