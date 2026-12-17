//! Journal Rust vers logcat (tag `rust-mesh`) : une couche `tracing` minimale au-dessus de liblog.
//! Sans abonné, les `tracing::warn!` du moteur (relais WSS, handshakes...) étaient perdus sur Android.

use std::fmt::Write as _;
use std::sync::Once;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// Niveau minimal journalisé (variable `RUST_LOG` non lue sur Android : INFO fixe).
const MIN_LEVEL: Level = Level::INFO;

/// Niveau de priorité liblog correspondant à un niveau `tracing`.
pub fn priority(l: &Level) -> i32 {
    match *l {
        Level::ERROR => 6, // ANDROID_LOG_ERROR
        Level::WARN => 5,  // ANDROID_LOG_WARN
        Level::INFO => 4,  // ANDROID_LOG_INFO
        Level::DEBUG => 3, // ANDROID_LOG_DEBUG
        Level::TRACE => 2, // ANDROID_LOG_VERBOSE
    }
}

/// Met en forme un événement : `cible: message champ=valeur ...`.
#[derive(Default)]
struct Line(String);

impl Visit for Line {
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            let _ = write!(self.0, "{v:?}");
        } else {
            let _ = write!(self.0, " {}={v:?}", f.name());
        }
    }
}

pub fn format_event(target: &str, e: &Event<'_>) -> String {
    let mut l = Line::default();
    e.record(&mut l);
    format!("{target}: {}", l.0)
}

#[cfg(target_os = "android")]
fn write_log(prio: i32, msg: &str) {
    use std::ffi::{CString, c_char, c_int};
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }
    let tag = c"rust-mesh";
    // Un NUL interne ferait échouer CString : on le remplace.
    let Ok(text) = CString::new(msg.replace('\0', " ")) else { return };
    // SAFETY : chaînes C valides et terminées par NUL pendant l'appel.
    unsafe { __android_log_write(prio, tag.as_ptr(), text.as_ptr()) };
}

#[cfg(not(target_os = "android"))]
fn write_log(_prio: i32, _msg: &str) {}

struct Logcat;

impl<S: Subscriber> Layer<S> for Logcat {
    fn on_event(&self, e: &Event<'_>, _ctx: Context<'_, S>) {
        let m = e.metadata();
        if *m.level() > MIN_LEVEL {
            return;
        }
        write_log(priority(m.level()), &format_event(m.target(), e));
    }
}

/// Installe l'abonné global (idempotent).
pub fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::registry().with(Logcat).try_init();
        tracing::info!("journal Rust vers logcat (tag rust-mesh) actif");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorites() {
        assert_eq!(priority(&Level::ERROR), 6);
        assert_eq!(priority(&Level::WARN), 5);
        assert_eq!(priority(&Level::INFO), 4);
    }

    #[test]
    fn init_idempotent_et_evenements_formates() {
        init();
        init();
        tracing::warn!(peer = "abc", "essai");
    }
}
