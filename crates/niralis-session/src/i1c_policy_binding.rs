/// Binary policy image header fields that bind a kernel re-serialization
/// to the linked file: policy version, config word (MLS + unknown
/// handling), symbol-table count and ocontext count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PolicyImageHeader {
    version: u32,
    config: u32,
    sym_num: u32,
    ocon_num: u32,
}

fn parse_policy_image_header(bytes: &[u8]) -> Option<PolicyImageHeader> {
    // Layout: SELINUX_MAGIC (LE u32), platform string length (LE u32),
    // platform string, then LE u32 version/config/sym_num/ocon_num.
    let word = |offset: usize| -> Option<u32> {
        let chunk: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(chunk))
    };
    if word(0)? != 0xf97c_ff8c {
        return None;
    }
    let string_len: usize = usize::try_from(word(4)?).ok()?;
    if string_len == 0 || string_len > 32 {
        return None;
    }
    let fields: usize = 8usize.checked_add(string_len)?;
    Some(PolicyImageHeader {
        version: word(fields)?,
        config: word(fields + 4)?,
        sym_num: word(fields + 8)?,
        ocon_num: word(fields + 12)?,
    })
}

fn installed_policy_path(version: u32) -> String {
    format!("/etc/selinux/targeted/policy/policy.{version}")
}

fn verify_effective_binding(
    kernel_bytes: &[u8],
    file_bytes: &[u8],
    expected_file_sha256: &str,
) -> bool {
    if kernel_bytes.len() > 64 * 1024 * 1024 || file_bytes.len() > 64 * 1024 * 1024 {
        return false;
    }
    let (Some(kernel), Some(file)) = (
        parse_policy_image_header(kernel_bytes),
        parse_policy_image_header(file_bytes),
    ) else {
        return false;
    };
    kernel == file && format!("{:x}", Sha256::digest(file_bytes)) == expected_file_sha256
}
