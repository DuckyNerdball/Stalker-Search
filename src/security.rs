use rand::RngCore;

pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    let headers = request.split("\r\n\r\n").next()?;
    let mut values = headers.lines().skip(1).filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    });
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

/// Loopback binding alone does not prevent requests originating from websites.
pub fn trusted_request(request: &str, port: u16) -> bool {
    if header(request, "Host") != Some(format!("127.0.0.1:{port}").as_str()) {
        return false;
    }
    // Reject duplicate Origin headers as well as untrusted origins.
    let origin_count = request
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .filter(|line| {
            line.split_once(':')
                .map_or(false, |(key, _)| key.eq_ignore_ascii_case("Origin"))
        })
        .count();
    match header(request, "Origin") {
        None => origin_count == 0,
        Some(origin) if origin == format!("http://127.0.0.1:{port}") => true,
        Some(origin) => url::Url::parse(origin).map_or(false, |u| {
            u.scheme() == "moz-extension"
                && u.host_str().is_some()
                && (u.path().is_empty() || u.path() == "/")
                && u.query().is_none()
                && u.fragment().is_none()
        }),
    }
}

pub const FORBIDDEN: &str =
    "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_foreign_origins_rebinding_and_duplicate_headers() {
        for extra in [
            "Origin: https://example.org\r\n",
            "Origin: null\r\n",
            "Origin: http://127.0.0.1:7878\r\nOrigin: https://example.org\r\n",
        ] {
            assert!(!trusted_request(
                &format!("POST /api/quit HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n{extra}\r\n"),
                7878
            ));
        }
        assert!(!trusted_request(
            "GET / HTTP/1.1\r\nHost: example.org:7878\r\n\r\n",
            7878
        ));
        assert!(trusted_request("GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nOrigin: moz-extension://test-extension\r\n\r\n", 7878));
    }
}

/// Write via a new private inode, including when replacing an older public file.
pub fn private_write(path: &std::path::Path, value: &str) -> std::io::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    let tmp = path.with_file_name(format!(".stalker-{}.tmp", new_token()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| {
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[test]
#[cfg(unix)]
fn replaces_public_files_privately() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(new_token());
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    private_write(&path, "new").unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::remove_file(path).unwrap();
}

fn pairing_path() -> anyhow::Result<std::path::PathBuf> {
    Ok(crate::config::AppConfig::config_path()?.with_file_name("companion.key"))
}

pub fn generate_pairing_key() -> anyhow::Result<String> {
    let path = pairing_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = new_token();
    private_write(&path, &key)?;
    Ok(key)
}

pub fn pair() -> anyhow::Result<()> {
    let key = generate_pairing_key()?;
    println!("Paste this private code into the Firefox companion popup. Running pair again revokes the old code.\n{key}");
    Ok(())
}

pub fn pairing_key() -> anyhow::Result<String> {
    let key = std::fs::read_to_string(pairing_path()?).unwrap_or_default();
    anyhow::ensure!(
        key.len() == 64 && key.bytes().all(|c| c.is_ascii_hexdigit()),
        "Select Pair Firefox or run the pair command, then save the code in the Firefox companion before scanning."
    );
    Ok(key)
}
