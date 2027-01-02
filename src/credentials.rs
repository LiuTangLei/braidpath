use crate::*;
use fs2::FileExt;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fs, io::Write, path::Path};

pub const MESH_NAME: &str = "mesh.braidpath.invalid";

#[derive(Clone, Serialize, Deserialize)]
pub struct ClientKey {
    pub trust: String,
    pub access: String,
}
#[derive(Serialize, Deserialize)]
pub struct Cluster {
    pub client: ClientKey,
    authority: String,
    pub membership: String,
}
pub struct Identity {
    pub cert: String,
    pub key: String,
    pub token: String,
}
pub(crate) fn secret() -> String {
    use rand::TryRngCore;
    let mut bytes = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .expect("operating system entropy");
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid BraidPath JSON in {}", path.display()))
}

pub fn save(path: &Path, data: &[u8]) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("missing directory")?)?;
    temp.write_all(data)?;
    temp.persist(path)?;
    Ok(())
}
fn private_dir() -> fs::DirBuilder {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = builder;
        b.mode(0o700);
        b
    };
    builder
}

pub fn directory(dir: &Path) -> Result<()> {
    private_dir().recursive(true).create(dir)?;
    Ok(())
}

pub fn token(path: &Path) -> Result<String> {
    let token = fs::read_to_string(path)
        .with_context(|| format!("cannot read token file {}", path.display()))?
        .trim()
        .to_owned();
    ensure!(
        token.len() >= 32 && token.len() <= 256,
        "token must be 32–256 bytes"
    );
    Ok(token)
}
pub fn init(dir: &Path, name: String) -> Result<()> {
    ensure!(
        !dir.exists(),
        "refusing to replace existing identity directory"
    );
    // This issuer signs only this identity. Discard its key after init.
    let mut ca = ca_params();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "BraidPath local CA");
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let issuer = rcgen::CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;
    let key = KeyPair::generate()?;
    let mut leaf = CertificateParams::new(vec![name])?;
    leaf.use_authority_key_identifier_extension = true;
    let cert = leaf.signed_by(&key, &issuer)?;
    if let Some(parent) = dir.parent() {
        directory(parent)?;
    }
    private_dir().create(dir)?;
    save(&dir.join("ca.pem"), issuer.pem().as_bytes())?;
    save(&dir.join("cert.pem"), cert.pem().as_bytes())?;
    save(&dir.join("key.pem"), key.serialize_pem().as_bytes())?;
    save(&dir.join("token"), secret().as_bytes())
}

pub(super) fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
}
pub fn node_name(id: &str) -> String {
    // Encode user-visible node IDs as a single DNS label.
    let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("n{hex}.{MESH_NAME}")
}
impl Cluster {
    fn new() -> Result<Self> {
        let key = KeyPair::generate()?;
        let cert = ca_params().self_signed(&key)?;
        Ok(Self {
            client: ClientKey {
                trust: cert.pem(),
                access: secret(),
            },
            authority: key.serialize_pem(),
            membership: secret(),
        })
    }

    pub fn load(args: &cli::MeshServer) -> Result<(Self, Identity, fs::File)> {
        let dir = &args.dir;
        directory(dir)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("node.lock"))?;
        lock.try_lock_exclusive()
            .context("node directory already in use")?;
        let path = dir.join("server-key.json");
        let existing = path.exists();
        let cluster: Self = if existing {
            let saved: Self = read(&path)?;
            if let Some(join) = &args.join_key
                && join.exists()
            {
                let incoming: Self = read(join)?;
                ensure!(
                    incoming.membership == saved.membership
                        && incoming.client.trust == saved.client.trust,
                    "different cluster"
                );
            }
            saved
        } else {
            ensure!(
                fs::read_dir(dir)?.count() == 1,
                "use an empty directory for a new node"
            );
            match (&args.join_key, args.join.is_empty()) {
                (Some(key), false) => read(key)?,
                (None, true) => Self::new()?,
                _ => bail!("a new member requires both --join and --join-key"),
            }
        };
        ensure!(
            cluster.client.access.len() >= 32 && cluster.membership.len() >= 32,
            "invalid secrets"
        );
        let issuer = Issuer::new(ca_params(), KeyPair::from_pem(&cluster.authority)?);
        let key = KeyPair::generate()?;
        let params = CertificateParams::new(vec![MESH_NAME.into(), node_name(&args.id)])?;
        let cert = params.signed_by(&key, &issuer)?;
        let identity = Identity {
            cert: cert.pem(),
            key: key.serialize_pem(),
            token: cluster.client.access.clone(),
        };
        if !existing {
            save(&path, &serde_json::to_vec(&cluster)?)?;
        }
        save(
            &dir.join("client-key.json"),
            &serde_json::to_vec(&cluster.client)?,
        )?;
        Ok((cluster, identity, lock))
    }
}
