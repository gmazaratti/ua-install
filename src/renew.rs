//! Seven more days, without the cable and without the password.
//!
//! What ends after a week is not the signature but the permission slip beside it, the
//! provisioning profile. A new slip for the same certificate is enough, and the iPhone takes
//! it over the same tunnel that the desktop app uses for Wi-Fi. So nothing is signed and
//! nothing is installed again here.
//!
//! For that, an install leaves four things in the computer's password store: Apple's token
//! for the developer service (never the password), what was signed and with which
//! certificate, and a key of this computer's own to the iPhone.
//!
//! Everything is checked before the iPhone is touched, the new slips go on before the old
//! ones come off, and anything unexpected ends it with the app still working as before.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use idevice::{
    IdeviceError, ReadWrite, RsdService,
    afc::{AfcClient, opcode::AfcFopenMode},
    house_arrest::HouseArrestClient,
    remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket, connect_tls_psk_tunnel_native},
    rsd::RsdHandshake,
    tcp::{adapter::Adapter, handle::AdapterHandle},
};
use isideload::{
    anisette::AnisetteDataGenerator,
    auth::{apple_account::AppToken, grandslam::GrandSlam},
    dev::{
        app_groups::AppGroupsApi,
        app_ids::{AppId, AppIdsApi},
        certificates::CertificatesApi,
        developer_session::DeveloperSession,
        devices::DevicesApi,
        teams::{DeveloperTeam, TeamsApi},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::RwLock,
    time::timeout,
};

use crate::{Wrong, at, from_report, identity, isideload_report::Report, store, wrong};

const TOKEN: &str = "renew.token";
const KEY: &str = "renew.key";
const ABOUT: &str = "renew.about";
/// How long the iPhone gets for one answer.
const STEP: Duration = Duration::from_secs(12);
/// Where the app looks for its new end date. The one in its own bundle never changes.
const NOTE: &str = "/Documents/renewed.json";

/// What was put on the iPhone, and for whom. No name, no address.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct About {
    pub adsid: String,
    pub token_ends: u64,
    pub team: String,
    pub udid: String,
    /// The app first, then its parts: what each is called to Apple, and shown as.
    pub apps: Vec<(String, String)>,
    /// Of the certificate it is signed with. Another one would not open it.
    pub serial: String,
    pub until: Option<u64>,
}

/// After an install. A failure here is no failure of the install: the next one is over the cable.
pub fn keep(about: &About, token: &AppToken, key: &RpPairingFile) -> Result<(), Report> {
    let s = store();
    forget();
    s.store_data(TOKEN, token.token.as_bytes())?;
    s.store_data(KEY, &key.to_bytes())?;
    // Last, because it is what says that the others are there.
    s.store_data(ABOUT, &serde_json::to_vec(about)?)
}

pub fn forget() {
    let s = store();
    for k in [ABOUT, TOKEN, KEY] {
        let _ = s.delete(k);
    }
}

fn about() -> Option<About> {
    serde_json::from_slice(&store().retrieve_data(ABOUT).ok()??).ok()
}

/// Whether there is something to renew. Says nothing that names anyone.
pub fn saved() -> Value {
    match about() {
        Some(a) => json!({"done": true, "saved": true, "until": a.until, "app_id": a.apps.first().map(|x| &x.0), "token_ends": a.token_ends}),
        None => json!({"done": true, "saved": false}),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The iPhone, reached through the air. The last field ends the tunnel when it goes.
struct Phone {
    stack: AdapterHandle,
    services: RsdHandshake,
}

async fn step<T>(what: &str, f: impl Future<Output = Result<T, IdeviceError>>) -> Result<T, Wrong> {
    match timeout(STEP, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(refusal(what, &e)),
        Err(_) => Err(wrong("asleep", format!("{what}: no answer"))),
    }
}

/// An iPhone that was not unlocked for a while hides these services.
fn refusal(what: &str, e: &IdeviceError) -> Wrong {
    let t = format!("{e:?} {e}").to_lowercase();
    let code = if ["unlocked", "devicelocked", "passwordprotected", "servicenotfound"].iter().any(|w| t.contains(w)) {
        "locked"
    } else if t.contains("pair verify failed") {
        "key"
    } else {
        "asleep"
    };
    wrong(code, format!("{what}: {e}"))
}

async fn reach(to: SocketAddr, key: &RpPairingFile) -> Result<Phone, Wrong> {
    let dial = |port: u16| async move {
        let s = TcpStream::connect(SocketAddr::new(to.ip(), port)).await.map_err(IdeviceError::from)?;
        Ok::<Box<dyn ReadWrite>, IdeviceError>(Box::new(s))
    };
    let sock = step("reaching the iPhone", dial(to.port())).await?;
    let mut pairing = RemotePairingClient::new(RpPairingSocket::new(sock), "UseAlibi");
    step("hello", pairing.attempt_pair_verify()).await?;
    // Nothing more than this: the library's own connect() would go on to pair afresh, which
    // asks the person to trust a computer in the middle of the night.
    let mut key = key.clone();
    step("pairing", pairing.validate_pairing(&mut key)).await?;
    let port = step("asking for a tunnel", pairing.create_tcp_listener()).await?;
    let sock = step("reaching the tunnel", dial(port)).await?;
    let tunnel = step("tunnel", connect_tls_psk_tunnel_native(sock, pairing.encryption_key())).await?;
    let (Ok(us), Ok(them)) = (tunnel.info.client_address.parse(), tunnel.info.server_address.parse()) else {
        return Err(wrong("asleep", "tunnel: no address"));
    };
    let (mtu, port) = (tunnel.info.mtu as usize, tunnel.info.server_rsd_port);
    let mut stack = Adapter::new(Box::new(tunnel.into_inner()), us, them);
    stack.set_mss(mtu.clamp(1280, 8192) - 60);
    let mut stack = stack.to_async_handle();
    let services = step("services", async { RsdHandshake::new(stack.connect(port).await?).await }).await?;
    Ok(Phone { stack, services })
}

/// iOS's keeper of the profiles. The library has one too, but it reads the answer as a
/// number without a sign, and iOS refuses with a negative one: the reason would be lost.
struct Keeper(Box<dyn ReadWrite>);

impl RsdService for Keeper {
    fn rsd_service_name() -> std::borrow::Cow<'static, str> {
        "com.apple.misagent.shim.remote".into()
    }

    async fn from_stream(stream: Box<dyn ReadWrite>) -> Result<Self, IdeviceError> {
        let mut k = Keeper(stream);
        k.send(&plist::Dictionary::from_iter([("Label", ""), ("ProtocolVersion", "2"), ("Request", "RSDCheckin")])).await?;
        for expected in ["RSDCheckin", "StartService"] {
            let d = k.read().await?;
            if let Some(e) = d.get("Error").and_then(|e| e.as_string()) {
                return Err(IdeviceError::UnknownErrorType(e.into()));
            }
            if d.get("Request").and_then(|v| v.as_string()) != Some(expected) {
                return Err(IdeviceError::UnexpectedResponse(expected.into()));
            }
        }
        Ok(k)
    }
}

impl Keeper {
    async fn send(&mut self, d: &plist::Dictionary) -> Result<(), IdeviceError> {
        let mut b = vec![];
        plist::to_writer_xml(&mut b, d)?;
        self.0.write_all(&(b.len() as u32).to_be_bytes()).await?;
        self.0.write_all(&b).await?;
        Ok(self.0.flush().await?)
    }

    async fn read(&mut self) -> Result<plist::Dictionary, IdeviceError> {
        let n = self.0.read_u32().await? as usize;
        if n > 32 << 20 {
            return Err(IdeviceError::UnexpectedResponse("too long an answer".into()));
        }
        let mut b = vec![0; n];
        self.0.read_exact(&mut b).await?;
        Ok(plist::from_bytes(&b)?)
    }

    async fn ask(&mut self, q: &plist::Dictionary) -> Result<plist::Dictionary, IdeviceError> {
        self.send(q).await?;
        self.read().await
    }
}

impl Phone {
    async fn ask(&mut self, what: &str, q: plist::Dictionary) -> Result<plist::Dictionary, Wrong> {
        let mut k = step("profiles", Keeper::connect_rsd(&mut self.stack, &mut self.services)).await?;
        let r = step(what, k.ask(&q)).await?;
        match status(&r) {
            Some(0) => Ok(r),
            Some(n) => Err(wrong("refused", format!("{what}: {n:#x}"))),
            None => Err(wrong("refused", format!("{what}: no status"))),
        }
    }

    async fn all(&mut self) -> Result<Vec<Slip>, Wrong> {
        let r = self.ask("reading the profiles", request("CopyAll", None)).await?;
        let list = r.get("Payload").and_then(|v| v.as_array()).ok_or_else(|| wrong("refused", "reading the profiles: no list"))?;
        Ok(list.iter().filter_map(|v| Slip::read(v.as_data()?)).collect())
    }

    async fn add(&mut self, slip: &[u8]) -> Result<(), Wrong> {
        let q = request("Install", Some(("Profile", plist::Value::Data(slip.to_vec()))));
        self.ask("installing a profile", q).await.map(|_| ())
    }

    async fn remove(&mut self, id: &str) -> Result<(), Wrong> {
        self.ask("removing a profile", request("Remove", Some(("ProfileID", id.into())))).await.map(|_| ())
    }

    async fn note(&mut self, app: &str, until: u64) -> Result<(), Wrong> {
        let c = step("the app's folder", HouseArrestClient::connect_rsd(&mut self.stack, &mut self.services)).await?;
        let mut afc = step("the app's folder", c.vend_documents(app)).await?;
        step("the new date", write(&mut afc, NOTE, json!({"until": until}).to_string().as_bytes())).await
    }
}

async fn write(afc: &mut AfcClient, to: &str, bytes: &[u8]) -> Result<(), IdeviceError> {
    let mut f = afc.open(to, AfcFopenMode::WrOnly).await?;
    f.write_entire(bytes).await?;
    f.close().await
}

fn request(kind: &str, what: Option<(&str, plist::Value)>) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("MessageType".into(), kind.into());
    if let Some((k, v)) = what {
        d.insert(k.into(), v);
    }
    d.insert("ProfileType".into(), "Provisioning".into());
    d
}

fn status(r: &plist::Dictionary) -> Option<u32> {
    let v = r.get("Status")?;
    v.as_unsigned_integer().map(|n| n as u32).or_else(|| v.as_signed_integer().map(|n| n as u32))
}

/// What a permission slip says.
#[derive(Debug, Clone)]
pub struct Slip {
    uuid: String,
    /// With the team in front, as iOS writes it.
    app: String,
    groups: Vec<String>,
    phones: Vec<String>,
    certificates: Vec<Vec<u8>>,
    until: u64,
}

impl Slip {
    /// It is a signed message with a property list in the middle, readable as it is.
    pub fn read(b: &[u8]) -> Option<Slip> {
        let find = |w: &[u8]| b.windows(w.len()).position(|x| x == w);
        let (from, to) = (find(b"<?xml")?, find(b"</plist>")? + 8);
        let d: plist::Dictionary = plist::from_bytes(b.get(from..to)?).ok()?;
        let list = |d: &plist::Dictionary, k: &str| d.get(k).and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let words = |v: Vec<plist::Value>| v.into_iter().filter_map(plist::Value::into_string).collect::<Vec<_>>();
        let rights = d.get("Entitlements")?.as_dictionary()?;
        let end: std::time::SystemTime = d.get("ExpirationDate")?.as_date()?.into();
        Some(Slip {
            uuid: d.get("UUID")?.as_string()?.into(),
            app: rights.get("application-identifier")?.as_string()?.into(),
            groups: words(list(rights, "com.apple.security.application-groups")),
            phones: words(list(&d, "ProvisionedDevices")),
            certificates: list(&d, "DeveloperCertificates").into_iter().filter_map(plist::Value::into_data).collect(),
            until: end.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs(),
        })
    }

    fn of(&self, team: &str, app: &str) -> bool {
        // Never by the ending alone: another team's app may end the same way.
        self.app.split_once('.').is_some_and(|(t, a)| t == team && a == app)
    }

    /// Whether the app that is on the iPhone opens with this one. Says what is missing.
    fn fits(&self, a: &About, app: &str, certificate: &[u8], now: u64) -> Result<(), &'static str> {
        if !self.of(&a.team, app) {
            return Err("it is for another app");
        }
        if !self.phones.contains(&a.udid) {
            return Err("this iPhone is not in it");
        }
        if !self.certificates.iter().any(|c| c == certificate) {
            return Err("the certificate is not in it");
        }
        if !self.groups.iter().any(|g| Some(g.as_str()) == group(a).as_deref()) {
            return Err("the app group is not in it");
        }
        if self.until < now + 86_400 {
            return Err("it ends too soon");
        }
        Ok(())
    }
}

fn group(a: &About) -> Option<String> {
    a.apps.first().map(|(id, _)| format!("group.{id}"))
}

/// The old slips of this app. Left in place, iOS may go by the one that ends first.
fn old<'a>(all: &'a [Slip], new: &[Slip], a: &About) -> Vec<&'a str> {
    all.iter()
        .filter(|s| a.apps.iter().any(|(id, _)| s.of(&a.team, id)))
        .filter(|s| new.iter().all(|n| n.uuid != s.uuid))
        .map(|s| s.uuid.as_str())
        .collect()
}

fn serial(s: &str) -> String {
    s.trim_start_matches('0').to_uppercase()
}

/// A refused token looks like any other failure to the library: what is known is that the
/// server answered, and with what.
fn apple(e: Report) -> Wrong {
    let w = from_report("network", e);
    if w.detail.contains("Developer request failed") || w.detail.contains("developer 1100") {
        return wrong("signin", w.detail);
    }
    w
}

async fn session(a: &About, token: String) -> Result<DeveloperSession, Wrong> {
    let who = AnisetteDataGenerator::new(Arc::new(RwLock::new(identity()?)));
    let info = who.get_client_info().await.map_err(|e| from_report("network", e))?;
    let client = GrandSlam::new(info, false, None).await.map_err(|e| from_report("network", e))?;
    let token = AppToken { token, duration: 0, expiry: a.token_ends };
    Ok(DeveloperSession::new(token, a.adsid.clone(), Arc::new(client), who))
}

/// The two entries at Apple the slips are made for. Those of a free account end after a week too.
async fn entries(s: &mut DeveloperSession, team: &DeveloperTeam, a: &About) -> Result<Vec<AppId>, Wrong> {
    let there = s.list_app_ids(team, None).await.map_err(apple)?.app_ids;
    let mut mine = vec![];
    for (id, name) in &a.apps {
        mine.push(match there.iter().find(|x| &x.identifier == id) {
            Some(x) => x.clone(),
            None => s.add_app_id(team, name, id, None).await.map_err(apple)?,
        });
    }
    let (_, name) = a.apps.first().ok_or_else(|| wrong("not_saved", "no app"))?;
    let shared = s.ensure_app_group(team, name, &group(a).unwrap_or_default(), None).await.map_err(apple)?;
    for x in &mut mine {
        x.ensure_group_feature(s, team).await.map_err(apple)?;
        s.assign_app_group(team, &shared, x, None).await.map_err(apple)?;
    }
    Ok(mine)
}

pub async fn renew(q: Value) -> Result<Value, Wrong> {
    let mut a = about().ok_or_else(|| wrong("not_saved", ""))?;
    let secret = |k: &str| store().retrieve_data(k).ok().flatten().ok_or_else(|| wrong("not_saved", k));
    let token = String::from_utf8(secret(TOKEN)?).map_err(|_| wrong("not_saved", TOKEN))?;
    let key = RpPairingFile::from_bytes(&secret(KEY)?).map_err(|_| wrong("not_saved", KEY))?;
    if a.token_ends < now() {
        return Err(wrong("signin", "the token ended"));
    }

    // The iPhone first: without it there is no reason to ask Apple for anything.
    at("finding", 0.0);
    let targets: Vec<SocketAddr> =
        q["targets"].as_array().into_iter().flatten().filter_map(|t| t.as_str()?.parse().ok()).take(12).collect();
    let mut phone = Err(wrong("asleep", "no address"));
    for t in targets {
        match reach(t, &key).await {
            // Another iPhone of the same person does not know this key: go on looking. But
            // one that answered says more than one that did not.
            Err(e) if e.code == "asleep" && phone.as_ref().is_err_and(|p: &Wrong| p.code != "asleep") => {}
            Err(e) => phone = Err(e),
            Ok(p) => {
                phone = Ok(p);
                break;
            }
        }
    }
    let mut phone = phone?;
    let before = phone.all().await?;

    at("account", 0.0);
    let mut s = session(&a, token).await?;
    let team = s
        .list_teams()
        .await
        .map_err(apple)?
        .into_iter()
        .find(|t| t.team_id == a.team)
        .ok_or_else(|| wrong("signin", "the team is gone"))?;
    let certificate = s
        .list_ios_certs(&team)
        .await
        .map_err(apple)?
        .into_iter()
        .find(|c| c.serial_number.as_deref().map(serial).as_deref() == Some(&a.serial))
        .and_then(|c| c.cert_content)
        .ok_or_else(|| wrong("certificate_gone", ""))?;
    s.ensure_device_registered(&team, "iPhone", &a.udid, None).await.map_err(apple)?;
    let ids = entries(&mut s, &team, &a).await?;

    at("renewing", 0.0);
    let (mut raw, mut new) = (vec![], vec![]);
    for x in &ids {
        let p = s.download_team_provisioning_profile(&team, x, None).await.map_err(apple)?;
        let bytes: Vec<u8> = p.encoded_profile.into();
        let slip = Slip::read(&bytes).ok_or_else(|| wrong("apple", "unreadable profile"))?;
        slip.fits(&a, &x.identifier, certificate.as_ref(), now()).map_err(|e| wrong("apple", format!("profile: {e}")))?;
        raw.push(bytes);
        new.push(slip);
    }
    for (i, b) in raw.iter().enumerate() {
        phone.add(b).await?;
        at("renewing", (i + 1) as f32 / (raw.len() + 1) as f32);
    }
    let after = phone.all().await?;
    if !new.iter().all(|n| after.iter().any(|x| x.uuid == n.uuid)) {
        return Err(wrong("refused", "the new profiles are not there"));
    }
    // From here it has worked. What follows only tidies up.
    let until = new.iter().map(|n| n.until).min().unwrap_or(0);
    let gone = old(&after, &new, &a);
    let mut kept = 0;
    for id in &gone {
        kept += phone.remove(id).await.is_err() as u32;
    }
    let told = phone.note(&a.apps[0].0, until).await.is_ok();
    a.until = Some(until);
    let _ = serde_json::to_vec(&a).map(|b| store().store_data(ABOUT, &b));
    at("renewing", 1.0);
    Ok(json!({"done": true, "renewed": true, "app_id": a.apps[0].0, "until": until, "told": told,
              "detail": format!("{} before, {} removed, {kept} left", before.len(), gone.len() as u32 - kept)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn about() -> About {
        About {
            adsid: "x".into(),
            token_ends: 9_999_999_999,
            team: "TEAM".into(),
            udid: "PHONE".into(),
            apps: vec![("a.b.TEAM".into(), "UseAlibi".into()), ("a.b.TEAM.w".into(), "Widgets".into())],
            serial: "AB1".into(),
            until: None,
        }
    }

    fn slip(uuid: &str, app: &str, days: u64) -> Slip {
        Slip {
            uuid: uuid.into(),
            app: app.into(),
            groups: vec!["group.a.b.TEAM".into()],
            phones: vec!["OTHER".into(), "PHONE".into()],
            certificates: vec![vec![1], vec![2]],
            until: days * DAY,
        }
    }

    #[test]
    fn a_slip_is_read_out_of_its_envelope() {
        let mut b = b"\x30\x82junk".to_vec();
        b.extend_from_slice(br#"<?xml version="1.0"?><plist version="1.0"><dict><key>UUID</key><string>U</string>
            <key>ExpirationDate</key><date>2026-12-30T00:00:00Z</date>
            <key>DeveloperCertificates</key><array><data>AQI=</data></array>
            <key>ProvisionedDevices</key><array><string>PHONE</string></array>
            <key>Entitlements</key><dict><key>application-identifier</key><string>TEAM.a.b.TEAM</string>
            <key>com.apple.security.application-groups</key><array><string>group.a.b.TEAM</string></array></dict></dict></plist>"#);
        b.extend_from_slice(b"\x00more");
        let s = Slip::read(&b).unwrap();
        assert_eq!((s.uuid.as_str(), s.until), ("U", 1798588800));
        assert!(s.fits(&about(), "a.b.TEAM", &[1, 2], 0).is_ok());
        assert!(Slip::read(b"nothing").is_none());
    }

    #[test]
    fn one_that_would_not_open_the_app_is_never_sent() {
        let (a, now) = (about(), 10 * DAY);
        let fits = |s: &Slip| s.fits(&a, "a.b.TEAM", &[2], now);
        let good = slip("n", "TEAM.a.b.TEAM", 17);
        assert!(fits(&good).is_ok());
        assert!(fits(&Slip { until: 10 * DAY + 3600, ..good.clone() }).is_err());
        assert!(fits(&Slip { phones: vec!["OTHER".into()], ..good.clone() }).is_err());
        assert!(fits(&Slip { certificates: vec![vec![3]], ..good.clone() }).is_err());
        assert!(fits(&Slip { groups: vec![], ..good.clone() }).is_err());
        assert!(fits(&Slip { app: "TEAM.a.b.TEAM.w".into(), ..good.clone() }).is_err());
        assert!(fits(&Slip { app: "ELSE.a.b.TEAM".into(), ..good }).is_err());
    }

    /// Only this app's own, and never the ones that were just put there.
    #[test]
    fn only_our_old_ones_are_removed() {
        let a = about();
        let new = [slip("n1", "TEAM.a.b.TEAM", 17), slip("n2", "TEAM.a.b.TEAM.w", 17)];
        let mut all = new.to_vec();
        all.push(slip("o1", "TEAM.a.b.TEAM", 12));
        all.push(slip("o2", "TEAM.a.b.TEAM.w", 12));
        all.push(slip("theirs", "TEAM.other.app", 12));
        all.push(slip("stranger", "ELSE.a.b.TEAM", 12));
        all.push(slip("wild", "TEAM.*", 12));
        assert_eq!(old(&all, &new, &a), ["o1", "o2"]);
    }

    #[test]
    fn a_refusal_with_a_sign_is_not_lost() {
        let r = |v: plist::Value| status(&plist::Dictionary::from_iter([("Status".to_string(), v)]));
        assert_eq!(r(0.into()), Some(0));
        assert_eq!(r((-402620395i64).into()), Some(0xe8008015));
        assert_eq!(status(&plist::Dictionary::new()), None);
    }

    #[test]
    fn serials_are_compared_as_numbers() {
        assert_eq!(serial("00ab1"), "AB1");
    }

    /// An iPhone that keeps its profiles as the real one does, behind the same framing.
    #[tokio::test]
    async fn the_keeper_speaks_the_iphones_language() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let phone = tokio::spawn(async move {
            let mut k = Keeper(Box::new(theirs));
            let d = |k: &str, v: plist::Value| plist::Dictionary::from_iter([(k.to_string(), v)]);
            assert_eq!(k.read().await.unwrap().get("Request").unwrap().as_string(), Some("RSDCheckin"));
            k.send(&d("Request", "RSDCheckin".into())).await.unwrap();
            k.send(&d("Request", "StartService".into())).await.unwrap();
            let q = k.read().await.unwrap();
            assert_eq!(q.get("MessageType").unwrap().as_string(), Some("Install"));
            assert_eq!(q.get("ProfileType").unwrap().as_string(), Some("Provisioning"));
            assert_eq!(q.get("Profile").unwrap().as_data(), Some(&[7u8, 8][..]));
            k.send(&d("Status", (-402620395i64).into())).await.unwrap();
        });
        let mut k = Keeper::from_stream(Box::new(ours)).await.unwrap();
        let r = k.ask(&request("Install", Some(("Profile", plist::Value::Data(vec![7, 8]))))).await.unwrap();
        assert_eq!(status(&r), Some(0xe8008015));
        phone.await.unwrap();
    }

    /// Reads and changes nothing: UA_TEST_KEY a key file, UA_TEST_TO the iPhone's address.
    /// Prints counts and days only.
    #[test]
    #[ignore = "needs an iPhone"]
    fn a_real_iphone_shows_its_profiles() {
        let run = || {
            tokio::runtime::Builder::new_multi_thread().thread_stack_size(8 << 20).enable_all().build().unwrap().block_on(async {
                let mut f: plist::Dictionary = plist::from_file(std::env::var("UA_TEST_KEY").unwrap()).unwrap();
                let mut names = vec![f.get("identifier").unwrap().clone()];
                names.extend(f.remove("names").and_then(plist::Value::into_array).unwrap_or_default());
                let to = std::env::var("UA_TEST_TO").unwrap().parse().unwrap();
                for n in names {
                    f.insert("identifier".into(), n);
                    let mut b = vec![];
                    plist::to_writer_xml(&mut b, &f).unwrap();
                    let t = std::time::Instant::now();
                    match reach(to, &RpPairingFile::from_bytes(&b).unwrap()).await {
                        Err(e) => {
                            println!("no: {} {}", e.code, e.detail);
                            if e.code != "key" {
                                return;
                            }
                        }
                        Ok(mut p) => {
                            println!("tunnel in {} ms", t.elapsed().as_millis());
                            match p.all().await {
                                Err(e) => println!("profiles: {} {}", e.code, e.detail),
                                Ok(all) => {
                                    println!("{} profiles in {} ms", all.len(), t.elapsed().as_millis());
                                    for s in all.iter().filter(|s| s.app.contains("usealibi")) {
                                        println!("ours: part={} hours_left={} phones={} certificates={} groups={}",
                                            s.app.matches('.').count(), s.until.saturating_sub(now()) / 3600, s.phones.len(), s.certificates.len(), s.groups.len());
                                    }
                                }
                            }
                            return;
                        }
                    }
                }
            })
        };
        std::thread::Builder::new().stack_size(8 << 20).spawn(run).unwrap().join().unwrap();
    }

    #[test]
    fn a_locked_iphone_is_told_from_one_that_is_away() {
        let e = |s: &str| refusal("x", &IdeviceError::InternalError(s.into())).code;
        assert_eq!(e("Device has not been unlocked recently"), "locked");
        assert_eq!(e("connection refused"), "asleep");
    }
}
