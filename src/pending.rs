//! Local fail-closed marker for mutations with an uncertain outcome.
use anyhow::{anyhow, bail, Context, Result};
use dreamhost_ddns::ddns::Target;
use dreamhost_ddns::dreamhost::RecordType;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub fn default_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".local/state"))
        });
    base.filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("dreamhost-ddns"))
        .ok_or_else(|| anyhow!("Cannot determine persistent state directory; specify --state-dir"))
}

pub struct Pending {
    path: PathBuf,
    owned: bool,
}
impl Pending {
    pub fn new(dir: &Path, target: &Target, family: RecordType) -> Self {
        let family = match family {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
        };
        // Target is already normalized and restricted to DNS hostname characters.
        let mut path = dir.to_path_buf();
        for label in target.fqdn().split('.') {
            path.push(format!("dns-{label}"));
        }
        path.push(format!("{family}.pending"));
        Self { path, owned: false }
    }
    pub fn ensure_clear(&self) -> Result<()> {
        if self
            .path
            .try_exists()
            .context("Cannot inspect pending mutation state")?
        {
            bail!("Unresolved mutation marker exists at {}; verify the previous operation before removing it. No new mutation permitted", self.path.display());
        }
        Ok(())
    }
    pub fn begin(&mut self, ip: IpAddr) -> Result<()> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("Invalid mutation state path"))?;
        fs::create_dir_all(parent).context("Cannot create persistent state directory")?;
        // Exclusive creation prevents two local processes from both entering mutation.
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path).with_context(|| {
            format!(
                "Cannot acquire mutation marker {}; no mutation attempted",
                self.path.display()
            )
        })?;
        self.owned = true;
        writeln!(file, "desired_ip={ip}\nstatus=unconfirmed\nDo not remove until the previous operation is reconciled.")?;
        file.sync_all()
            .context("Cannot sync pending mutation marker")?;
        #[cfg(unix)]
        fs::File::open(parent)?
            .sync_all()
            .context("Cannot sync pending mutation directory")?;
        log::info!("MUTATION_MARKER=CREATED path={}", self.path.display());
        Ok(())
    }
    pub fn complete(&mut self) -> Result<()> {
        if self.owned {
            fs::remove_file(&self.path)
                .context("Verified mutation but could not remove pending marker")?;
            self.owned = false;
            log::info!("MUTATION_MARKER=CLEARED");
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p =
                std::env::temp_dir().join(format!("ddns-pending-{:032x}", rand::random::<u128>()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn target() -> Target {
        Target::new("Home.Example.com.", None).unwrap()
    }
    fn ip() -> IpAddr {
        "8.8.8.8".parse().unwrap()
    }
    #[test]
    fn unchanged_does_not_create_marker() {
        let temp = Temp::new();
        let mut m = Pending::new(&temp.0, &target(), RecordType::A);
        m.ensure_clear().unwrap();
        m.complete().unwrap();
        assert!(!m.path.exists());
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
    }
    #[test]
    fn uncertain_operation_persists_across_instances() {
        let temp = Temp::new();
        {
            let mut m = Pending::new(&temp.0, &target(), RecordType::A);
            m.begin(ip()).unwrap();
        }
        let mut next = Pending::new(&temp.0, &target(), RecordType::A);
        assert!(next.ensure_clear().is_err());
        assert!(next.begin(ip()).is_err());
        next.complete().unwrap();
        assert!(next.path.exists());
    }
    #[test]
    fn verified_operation_clears_owned_marker() {
        let temp = Temp::new();
        let mut m = Pending::new(&temp.0, &target(), RecordType::A);
        m.begin(ip()).unwrap();
        assert!(m.path.exists());
        m.complete().unwrap();
        m.ensure_clear().unwrap();
    }
    #[test]
    fn families_have_separate_markers() {
        let temp = Temp::new();
        let mut v4 = Pending::new(&temp.0, &target(), RecordType::A);
        v4.begin(ip()).unwrap();
        let v6 = Pending::new(&temp.0, &target(), RecordType::Aaaa);
        v6.ensure_clear().unwrap();
    }
}
