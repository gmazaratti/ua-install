//! Puts UseAlibi on an iPhone, signed with the person's own Apple account.
//!
//! One JSON object a line, both ways. The desktop app starts it, sends one request, answers
//! what it asks, and shows what it says. It is a program of its own so that the password
//! lives in one short process and nowhere else: it is not stored, not logged, and Apple
//! itself only ever gets a proof of it (SRP), never the password.
//!
//! in   {"op":"check"}
//!      {"op":"install","email":"..","password":"..","app":"C:/..ipa","sha256":".."}
//!      {"op":"key","app_id":".."}             a new key for an app that is there
//!      {"op":"renew","targets":["ip:port"]}   seven more days, through the air. See renew.rs
//!      {"op":"saved"} {"op":"forget"}         what renewing needs: is it there, and away with it
//!      {"code":"123456"} {"sms":1} {"devices":true} {"resend":true} {"stop":true}
//! out  {"at":"login"|"account"|"signing"|"installing"|"key"|"finding"|"renewing","part":0.4}
//!      {"ask":"code","sms":false,"numbers":[{"id":1,"last":"12"}],"wrong":false,"choose":false}
//!      {"done":true,..}   or   {"error":"password","detail":".."}

mod files;
mod renew;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};

use idevice::{
    IdeviceError, IdeviceService,
    afc::opcode::AfcFopenMode,
    amfi::AmfiClient,
    house_arrest::HouseArrestClient,
    lockdown::LockdownClient,
    provider::{IdeviceProvider, UsbmuxdProvider},
    remote_pairing::{RemotePairingLockdownService, RpPairingFile},
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection},
};
use isideload::{
    SideloadError,
    anisette::remote_v3::{ANISETTE_STATE_KEY, RemoteV3AnisetteProvider},
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse as Answer},
    dev::{developer_session::DeveloperSession, devices::DevicesApi, teams::TeamsApi},
    sideload::{
        SideloaderBuilder, TeamSelection,
        cert_identity::CertificateIdentity,
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        install,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        device::IdeviceInfo,
        keyring_storage::KeyringStorage,
        storage::SideloadingStorage,
    },
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{Mutex, mpsc},
};

/// Under this name its signing key is kept in the computer's own password store.
const STORE: &str = "UseAlibi for iPhone";
/// How many identities to try before saying Apple is turning them down.
const IDENTITIES: u32 = 5;
/// Shown to the person in their Apple account's list of certificates.
const MACHINE: &str = "UseAlibi";
/// The oldest iOS the app opens on.
const OLDEST: u32 = 26;

fn say(v: Value) {
    use std::io::Write;
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{v}");
    let _ = o.flush();
}

fn at(what: &str, part: f32) {
    say(json!({"at": what, "part": (part.clamp(0.0, 1.0) * 100.0).round() / 100.0}));
}

/// What went wrong: a word the app has a sentence for, and a detail for support that can
/// hold no name, address or token.
struct Wrong {
    code: &'static str,
    detail: String,
}

fn wrong(code: &'static str, detail: impl Into<String>) -> Wrong {
    Wrong { code, detail: detail.into() }
}

impl From<IdeviceError> for Wrong {
    fn from(e: IdeviceError) -> Self {
        wrong(phone_word(&e), format!("{e}"))
    }
}

fn phone_word(e: &IdeviceError) -> &'static str {
    let t = format!("{e:?}").to_lowercase();
    if t.contains("passwordprotected") || t.contains("devicelocked") {
        "locked"
    } else if t.contains("userdeniedpairing") || t.contains("invalidhostid") || t.contains("pairingdialog") || t.contains("notfound") {
        "trust"
    } else {
        "phone"
    }
}

/// Apple's numbers for a refused sign-in.
fn apple_word(code: i64) -> &'static str {
    match code {
        -20101 | -22406 => "password",
        // Said before any password is looked at: there is no account by that name.
        -20970 => "email",
        // "Possible environment mismatch": about this computer's identity, not the account.
        -29004 => "identity",
        -20209 | -20210 | -20751 => "account_locked",
        -21669 => "code",
        -22421 | -45061 => "busy",
        // "You currently don't have access to this membership resource": new terms to agree to.
        4550 => "terms",
        7460 => "certificates",
        9120 | 9412 => "app_names",
        _ => "apple",
    }
}

/// Whether a team is the person's own. Apple calls a free account's team and a paid one held
/// by a single person the same thing; every other kind belongs to an organisation.
fn own(kind: Option<&str>) -> bool {
    kind.is_none_or(|k| k.eq_ignore_ascii_case("individual"))
}

/// Walks a library report. Only what is known to be plain is kept: it also carries whole
/// answers from Apple, and those hold names and tokens.
fn from_report(fallback: &'static str, r: isideload_report::Report) -> Wrong {
    let (mut code, mut said) = (None, Vec::new());
    for n in r.iter_reports() {
        if let Some(e) = n.downcast_current_context::<SideloadError>() {
            match e {
                SideloadError::AuthWithMessage(c, _) => {
                    code.get_or_insert(apple_word(*c));
                    said.push(format!("sign-in {c}"));
                }
                SideloadError::DeveloperError(c, _) => {
                    code.get_or_insert(apple_word(*c));
                    said.push(format!("developer {c}"));
                }
                SideloadError::IdeviceError(e) => {
                    code.get_or_insert(phone_word(e));
                    said.push(format!("{e}"));
                }
                SideloadError::PlistParseError(_) => said.push("unreadable answer".into()),
                SideloadError::InvalidBundle(_) => said.push("invalid app file".into()),
            }
        } else if let Some(e) = n.downcast_current_context::<IdeviceError>() {
            code.get_or_insert(phone_word(e));
            said.push(format!("{e}"));
        } else if let Some(s) = n.downcast_current_context::<&'static str>() {
            said.push((*s).into());
        }
    }
    let said = said.join("; ");
    let net = said.contains("anisette") || said.contains("Failed to send") || said.contains("Failed to request");
    wrong(code.unwrap_or(if net { "network" } else { fallback }), said)
}

/// The library names its error type through this crate.
mod isideload_report {
    pub use rootcause::Report;
}

/// Everything this writes goes into one new folder with a name nobody can guess, and the
/// folder goes when it does.
static OWN: OnceLock<PathBuf> = OnceLock::new();

fn own_folder() -> std::io::Result<PathBuf> {
    let to = std::env::temp_dir().join(format!("ua-{}", &uuid::Uuid::new_v4().simple().to_string()[..20]));
    #[allow(unused_mut)]
    let mut make = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
    // Fails if there is anything by that name.
    make.create(&to)?;
    Ok(to)
}

fn leave(with: i32) -> ! {
    if let Some(d) = OWN.get() {
        let _ = std::fs::remove_dir_all(d);
    }
    std::process::exit(with);
}

/// The app file, read once: what was checked is what gets signed, whatever happens to the
/// original meanwhile.
fn take(app: &Path, sha256: &str, to: &Path) -> Result<PathBuf, Wrong> {
    let bytes = std::fs::read(app).map_err(|_| wrong("no_app", ""))?;
    if !sha256.is_empty() {
        let is: String = ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if !is.eq_ignore_ascii_case(sha256) {
            return Err(wrong("no_app", "not the file it should be"));
        }
    }
    let own = to.join("UseAlibi.ipa");
    std::fs::write(&own, bytes).map_err(|_| wrong("no_app", "cannot be copied"))?;
    Ok(own)
}

type Lines = Arc<Mutex<mpsc::UnboundedReceiver<Value>>>;

/// Whatever is typed in. When the app goes away the line closes, and so does this.
fn listen() -> Lines {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let Ok(v) = serde_json::from_str::<Value>(&l) else { continue };
            if v["stop"] == true {
                break;
            }
            if tx.send(v).is_err() {
                break;
            }
        }
        leave(3);
    });
    Arc::new(Mutex::new(rx))
}

async fn phone() -> Result<UsbmuxdProvider, Wrong> {
    let addr = UsbmuxdAddr::from_env_var().map_err(|_| wrong("driver", "bad address"))?;
    let mut mux = UsbmuxdConnection::default().await.map_err(|e| wrong("driver", format!("{e}")))?;
    let mut usb: Vec<_> = mux
        .get_devices()
        .await
        .map_err(|e| wrong("driver", format!("{e}")))?
        .into_iter()
        .filter(|d| matches!(d.connection_type, Connection::Usb))
        .collect();
    match usb.len() {
        0 => Err(wrong("no_phone", "")),
        1 => Ok(usb.remove(0).to_provider(addr, "UseAlibi")),
        n => Err(wrong("two_phones", format!("{n}"))),
    }
}

async fn open(p: &UsbmuxdProvider) -> Result<LockdownClient, Wrong> {
    let mut l = LockdownClient::connect(p).await?;
    let pairing = p.get_pairing_file().await.map_err(|e| wrong("trust", format!("{e}")))?;
    l.start_session(&pairing).await?;
    Ok(l)
}

/// iOS version and whether Developer Mode is on. Refuses a phone the app cannot run on.
async fn check(p: &UsbmuxdProvider) -> Result<Value, Wrong> {
    let mut l = open(p).await?;
    let ios = l.get_value(Some("ProductVersion"), None).await?.as_string().unwrap_or("").to_string();
    let kind = l.get_value(Some("DeviceClass"), None).await?.as_string().unwrap_or("").to_string();
    if kind != "iPhone" {
        return Err(wrong("not_iphone", kind));
    }
    if major(&ios) < OLDEST {
        return Err(wrong("old_ios", ios));
    }
    let mut a = AmfiClient::connect(p).await?;
    let on = a.get_developer_mode_status().await?;
    Ok(json!({"ios": ios, "devmode": on}))
}

fn major(v: &str) -> u32 {
    v.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0)
}

/// Makes the iPhone's key over the cable and puts it where the app looks for it. It never
/// touches this computer's disk.
async fn key(p: &UsbmuxdProvider, app: &str) -> Result<(), Wrong> {
    at("key", 0.0);
    let bytes = pair(p).await?.to_bytes();
    at("key", 0.5);
    let mut last = None;
    // Right after an install the iPhone may not know the app yet.
    for _ in 0..5 {
        match put(p, app, &bytes).await {
            Ok(()) => {
                at("key", 1.0);
                return Ok(());
            }
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(wrong("key", last.map(|e| format!("{e}")).unwrap_or_default()))
}

/// A new key to the iPhone's developer services, which the cable vouches for.
async fn pair(p: &UsbmuxdProvider) -> Result<RpPairingFile, Wrong> {
    // The iPhone lists keys by this name, and an old one must not be answered for a new one.
    let host = format!("UseAlibi-{}", &uuid::Uuid::new_v4().simple().to_string()[..6]);
    let service = RemotePairingLockdownService::connect(p).await?;
    let mut client = service.into_client(&host)?;
    let mut file = RpPairingFile::generate(&host);
    tokio::time::timeout(Duration::from_secs(60), client.connect(&mut file, async || "000000".to_string()))
        .await
        .map_err(|_| wrong("trust", "the key was not confirmed in time"))??;
    Ok(file)
}

async fn put(p: &UsbmuxdProvider, app: &str, bytes: &[u8]) -> Result<(), IdeviceError> {
    let mut afc = HouseArrestClient::connect(p).await?.vend_documents(app).await?;
    let to = "/Documents/pairing.plist";
    let mut f = afc.open(to, AfcFopenMode::WrOnly).await?;
    f.write_entire(bytes).await?;
    f.close().await?;
    let mut f = afc.open(to, AfcFopenMode::RdOnly).await?;
    let back = f.read_entire().await?;
    f.close().await?;
    if back != bytes {
        return Err(IdeviceError::InternalError("the key did not arrive whole".into()));
    }
    Ok(())
}

/// The app and its parts, as Apple knows them, for renewing later.
fn parts(app: &std::path::Path) -> Vec<(String, String)> {
    let one = |dir: &std::path::Path| {
        let i: plist::Dictionary = plist::from_file(dir.join("Info.plist")).ok()?;
        let text = |k: &str| i.get(k).and_then(|v| v.as_string()).map(str::to_string);
        Some((text("CFBundleIdentifier")?, text("CFBundleName").unwrap_or_else(|| "UseAlibi".into())))
    };
    let mut all: Vec<_> = one(app).into_iter().collect();
    for e in std::fs::read_dir(app.join("PlugIns")).into_iter().flatten().flatten() {
        if e.path().extension().is_some_and(|x| x == "appex") {
            all.extend(one(&e.path()));
        }
    }
    all
}

/// What a signed app says about itself: its name to iOS, and until when it opens.
fn facts(app: &std::path::Path) -> Result<(String, Option<u64>), Wrong> {
    let bad = |_| wrong("signing", "the signed app cannot be read");
    let info: plist::Dictionary = plist::from_file(app.join("Info.plist")).map_err(bad)?;
    let id = info.get("CFBundleIdentifier").and_then(|v| v.as_string()).unwrap_or("").to_string();
    if id.is_empty() {
        return Err(wrong("signing", "the signed app has no name"));
    }
    let until = std::fs::read(app.join("embedded.mobileprovision")).ok().and_then(|b| expiry(&b));
    Ok((id, until))
}

fn expiry(profile: &[u8]) -> Option<u64> {
    let find = |w: &[u8]| profile.windows(w.len()).position(|x| x == w);
    let (a, b) = (find(b"<?xml")?, find(b"</plist>")? + 8);
    let d: plist::Dictionary = plist::from_bytes(profile.get(a..b)?).ok()?;
    let t: std::time::SystemTime = d.get("ExpirationDate")?.as_date()?.into();
    t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// UA_KEEP is set on Windows, by the app that starts this. See files.rs.
fn store() -> Box<dyn SideloadingStorage> {
    let words = Box::new(KeyringStorage::new(STORE.into()));
    match std::env::var_os("UA_KEEP") {
        Some(d) if !d.is_empty() => Box::new(files::Files::new(d.into(), words)),
        _ => words,
    }
}

/// Who this computer is to Apple.
fn identity() -> Result<RemoteV3AnisetteProvider, Wrong> {
    let i = RemoteV3AnisetteProvider::default_provider()
        .map_err(|e| from_report("network", e))?
        .set_storage(store())
        .set_serial_number("0".into());
    Ok(match std::env::var("UA_ANISETTE") {
        Ok(u) => i.set_url(&u),
        Err(_) => i,
    })
}

async fn code(rx: Lines, p: TwoFactorCallbackParams) -> Answer {
    say(json!({
        "ask": "code", "sms": p.sms, "choose": p.unknown, "wrong": p.last_error.is_some(),
        "sent": p.selected_number_id,
        "numbers": p.numbers.iter().map(|n| json!({"id": n.id, "last": n.last_two_digits})).collect::<Vec<_>>(),
    }));
    let v = rx.lock().await.recv().await.unwrap_or(Value::Null);
    if let Some(c) = v["code"].as_str() {
        Answer::SubmitCode(c.chars().filter(char::is_ascii_digit).collect())
    } else if let Some(n) = v["sms"].as_u64() {
        Answer::SendSms(n as u32)
    } else if v["devices"] == true {
        Answer::SendToDevices
    } else if v["resend"] == true {
        Answer::ResendCode
    } else {
        Answer::Abort
    }
}

/// Apple says it in thousandths of a second, and has said it in seconds.
fn ends(expiry: u64) -> u64 {
    if expiry > 100_000_000_000 { expiry / 1000 } else { expiry }
}

async fn put_on(rx: Lines, q: Value) -> Result<Value, Wrong> {
    let text = |k: &str| q[k].as_str().unwrap_or("").to_string();
    let (email, password, app) = (text("email").trim().to_string(), text("password"), PathBuf::from(text("app")));
    let sha256 = text("sha256");
    drop(q);
    if email.is_empty() || password.is_empty() {
        return Err(wrong("password", "empty"));
    }
    let app = take(&app, &sha256, OWN.get().ok_or_else(|| wrong("signing", "no folder"))?)?;
    let p = phone().await?;
    let state = check(&p).await?;

    at("login", 0.0);
    // Since about 20 December 2026 Apple refuses roughly half of the identities a computer
    // signs in with (-29004). It says so before it looks at the account or the password, and
    // says the same about that identity every time, so only another one helps.
    let mut left = IDENTITIES;
    let mut account = loop {
        let asked = rx.clone();
        let tried = // The address is part of what the password is proved with, and Apple keeps it in small letters.
        AppleAccount::builder(&email.to_lowercase())
            .anisette_provider(identity()?)
            .login(&password, move |x| {
                let rx = asked.clone();
                async move { Ok(code(rx, x).await) }
            })
            .await;
        left -= 1;
        match tried {
            Ok(a) => break a,
            Err(e) => {
                let e = from_report("apple", e);
                if e.code != "identity" {
                    return Err(e);
                }
                // Not kept, or the next try would start with it again.
                let _ = store().delete(ANISETTE_STATE_KEY);
                if left == 0 {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    drop(password);

    at("account", 0.0);
    // As DeveloperSession::from_account does it, but the token is wanted afterwards.
    let token = account.get_app_token("xcode.auth").await.map_err(|e| from_report("apple", e))?;
    let adsid = account.spd.as_ref().and_then(|d| d.get("adsid")).and_then(|v| v.as_string()).unwrap_or("").to_string();
    if adsid.is_empty() {
        return Err(wrong("apple", "no account number"));
    }
    let session = DeveloperSession::new(token.clone(), adsid.clone(), account.grandslam_client.clone(), account.anisette_generator.clone());
    let mut maker = SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(session, email.clone())
        .team_selection(TeamSelection::First)
        // Never cancels a certificate: other apps of theirs may be signed with it.
        .max_certs_behavior(MaxCertsBehavior::Error)
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(ExtensionsBehavior::RegisterAll))
        .storage(store())
        .machine_name(MACHINE.into())
        .build();
    // Their own, never the first on the list: an account can also belong to the team of a
    // company, and this would put a device and a certificate in there.
    let all = maker.get_dev_session().list_teams().await.map_err(|e| from_report("no_team", e))?;
    let kinds: Vec<_> = all.iter().map(|t| if own(t.r#type.as_deref()) { "own" } else { "company" }).collect();
    let kinds = format!("teams: {}", if kinds.is_empty() { "none".into() } else { kinds.join(", ") });
    let mine: Vec<_> = all.into_iter().filter(|t| own(t.r#type.as_deref())).collect();
    if mine.is_empty() {
        return Err(wrong(if kinds.ends_with("none") { "no_team" } else { "company" }, kinds));
    }
    let info = IdeviceInfo::from_device(&p).await.map_err(|e| from_report("phone", e))?;
    let mut team = Err(wrong("no_team", kinds.clone()));
    for t in mine {
        match maker.get_dev_session().ensure_device_registered(&t, &info.name, &info.udid, None).await {
            Ok(()) => {
                team = Ok(t);
                break;
            }
            Err(e) => {
                let e = from_report("apple", e);
                let terms = e.code == "terms";
                team = Err(wrong(e.code, format!("{}; {kinds}", e.detail)));
                if !terms {
                    break;
                }
            }
        }
    }
    let team = team?;

    at("signing", 0.0);
    // The one signing is about to use, made here if there is none. Renewing has to know it.
    let certificate = CertificateIdentity::retrieve::<MaxCertsCallbackBox>(
        MACHINE, &email, maker.get_dev_session(), &team, store().as_ref(), &MaxCertsBehavior::Error,
    )
    .await
    .map_err(|e| from_report("signing", e))?;
    let team_id = team.team_id.clone();
    let (signed, _) = maker
        .sign_app(app, Some(team), false, Some(|x: f32| async move { at("signing", x) }), None, None)
        .await
        .map_err(|e| from_report("signing", e))?;
    let (id, until) = facts(&signed)?;
    let apps = parts(&signed);

    at("installing", 0.0);
    let done = install::install_app(&p, &signed, |x| at("installing", x as f32 / 100.0)).await;
    // The folder made for it holds nothing but this app.
    let _ = std::fs::remove_dir_all(&signed);
    done.map_err(|e| from_report("installing", e))?;

    // The app is on the iPhone from here. Without a key it still opens and says so.
    let key = key(&p, &id).await;
    if let Err(e) = &key {
        say(json!({"note": "key", "why": e.code, "detail": e.detail}));
    }
    // So that next week needs neither the cable nor the password. A key of its own, because
    // the other one is the iPhone's alone.
    let about = renew::About { adsid, token_ends: ends(token.expiry), team: team_id, udid: info.udid.clone(), apps, serial: certificate.get_serial_number(), until };
    let renews = match pair(&p).await {
        Ok(k) => renew::keep(&about, &token, &k).map_err(|e| from_report("store", e)),
        Err(e) => Err(e),
    };
    if let Err(e) = &renews {
        // Half of it is of no use, and one of a former install would be about another one.
        renew::forget();
        say(json!({"note": "renew", "why": e.code, "detail": e.detail}));
    }
    Ok(json!({"done": true, "app_id": id, "until": until, "key": key.is_ok(), "devmode": state["devmode"], "renews": renews.is_ok()}))
}

async fn run(rx: Lines) -> Result<Value, Wrong> {
    let q = rx.lock().await.recv().await.unwrap_or(Value::Null);
    match q["op"].as_str() {
        Some("check") => {
            let p = phone().await?;
            let mut v = check(&p).await?;
            v["done"] = true.into();
            Ok(v)
        }
        Some("install") => put_on(rx, q).await,
        Some("key") => {
            key(&phone().await?, q["app_id"].as_str().unwrap_or("")).await?;
            Ok(json!({"done": true, "key": true}))
        }
        Some("renew") => renew::renew(q).await,
        Some("saved") => Ok(renew::saved()),
        Some("forget") => {
            renew::forget();
            Ok(json!({"done": true}))
        }
        _ => Err(wrong("request", "unknown")),
    }
}

fn main() {
    if let Ok(d) = own_folder() {
        // The library unpacks into the temporary folder, under a name of its own choosing.
        // SAFETY: nothing else runs yet.
        for k in ["TEMP", "TMP", "TMPDIR"] {
            unsafe { std::env::set_var(k, &d) };
        }
        let _ = OWN.set(d);
    }
    // Opening the tunnel needs more than the megabyte Windows gives a program's first thread.
    let all = || {
        let threads = tokio::runtime::Builder::new_multi_thread().thread_stack_size(ROOM).enable_all().build();
        threads.expect("threads").block_on(work())
    };
    let _ = std::thread::Builder::new().stack_size(ROOM).spawn(all).map(|t| t.join());
    std::process::exit(1);
}

const ROOM: usize = 8 << 20;

async fn work() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = isideload::init();
    let ok = match run(listen()).await {
        Ok(v) => {
            say(v);
            true
        }
        Err(e) => {
            say(json!({"error": e.code, "detail": e.detail}));
            false
        }
    };
    leave(if ok { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_date_is_read_out_of_a_profile() {
        let mut b = b"\x30\x82junk".to_vec();
        b.extend_from_slice(b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2026-12-30T00:00:00Z</date></dict></plist>");
        b.extend_from_slice(b"\x00more");
        assert_eq!(expiry(&b), Some(1798588800));
        assert_eq!(expiry(b"nothing"), None);
    }

    #[test]
    fn only_the_file_it_should_be() {
        let d = own_folder().unwrap();
        let (app, to) = (d.join("in.ipa"), d.join("own"));
        std::fs::create_dir(&to).unwrap();
        std::fs::write(&app, b"abc").unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let got = take(&app, &abc.to_uppercase(), &to).ok().unwrap();
        // Changed after it was looked at: not what is signed.
        std::fs::write(&app, b"abd").unwrap();
        assert_eq!(std::fs::read(&got).unwrap(), b"abc");
        assert_eq!(take(&app, abc, &to).err().unwrap().code, "no_app");
        assert!(take(&app, "", &to).is_ok());
        assert_eq!(take(&d.join("none"), "", &to).err().unwrap().code, "no_app");
        assert_ne!(own_folder().map(|x| (std::fs::remove_dir(&x), x).1).unwrap(), d);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn versions() {
        assert_eq!((major("26.6.1"), major("9"), major("")), (26, 9, 0));
    }

    #[test]
    fn the_end_of_a_token_is_in_seconds() {
        assert_eq!((ends(1_830_000_000_000), ends(1_830_000_000)), (1_830_000_000, 1_830_000_000));
    }

    #[test]
    fn a_company_is_never_used() {
        assert!(own(Some("Individual")) && own(None));
        assert!(!own(Some("Company/Organization")) && !own(Some("In-House")) && !own(Some("")));
        assert_eq!(apple_word(4550), "terms");
    }

    #[test]
    fn apples_numbers_have_a_word() {
        assert_eq!((apple_word(-20101), apple_word(-20970), apple_word(-29004), apple_word(7460), apple_word(1)), ("password", "email", "identity", "certificates", "apple"));
    }

    /// Asks Apple itself, once, about an address that does not exist. By hand only:
    /// cargo test --release -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn apple_does_not_know_this_one() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let identity = RemoteV3AnisetteProvider::default_provider()
            .unwrap()
            .set_storage(Box::new(isideload::util::storage::InMemoryStorage::new()))
            .set_serial_number("0".into());
        let r = AppleAccount::builder("zz.no.such.person.5b1e77q@gmail.com")
            .anisette_provider(identity)
            .login("not a password", |_| async { Ok(Answer::Abort) })
            .await;
        let e = from_report("apple", r.err().expect("nobody"));
        println!("{} | {}", e.code, e.detail);
        assert_eq!(e.code, "email");
    }
}
