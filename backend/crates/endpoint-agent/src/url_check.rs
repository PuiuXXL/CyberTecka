//! Verificarea locala a unui URL furnizat explicit (etapa 6, phishing minimal).
//!
//! Numai HTTP/HTTPS, hostname normalizat de parserul `url` (minuscule, IDNA,
//! punycode), potrivire cu blocklist-ul local versionat numai la limita unei
//! etichete DNS. Fara DNS, fara descarcare, fara browser; userinfo, query si
//! fragmentul se elimina inainte de logare. Necunoscut inseamna `unknown`, nu
//! sigur; o eroare de parsare este `malformed`, nu `allow`. Acest MVP nu
//! intercepteaza click-uri reale in browser.

use std::path::Path;

use security_common::msg::UrlVerdict;
use serde::Deserialize;
use url::{Host, Url};

use crate::error::Result;

/// Lista locala versionata.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocklist {
    /// Versiunea listei.
    pub version: u32,
    /// Domenii blocate (si subdomeniile lor).
    pub blocked: Vec<String>,
    /// Domenii permise explicit (si subdomeniile lor).
    pub allowed: Vec<String>,
}

/// Rezultatul verificarii.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlCheck {
    /// Verdictul.
    pub verdict: UrlVerdict,
    /// Hostname normalizat (gol daca URL-ul este invalid).
    pub host: String,
    /// URL fara userinfo/query/fragment (pentru loguri si eveniment).
    pub sanitized: String,
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.'))
}

impl Blocklist {
    /// Incarca lista.
    pub fn load(path: &Path) -> Result<Self> {
        let mut list: Blocklist = security_common::config::load(path)?;
        for d in list.blocked.iter_mut().chain(list.allowed.iter_mut()) {
            *d = d.trim_end_matches('.').to_ascii_lowercase();
        }
        Ok(list)
    }

    /// Verdictul pentru un URL.
    #[must_use]
    pub fn check(&self, raw: &str) -> UrlCheck {
        let malformed = || UrlCheck {
            verdict: UrlVerdict::Malformed,
            host: String::new(),
            sanitized: String::new(),
        };
        let Ok(url) = Url::parse(raw.trim()) else {
            return malformed();
        };
        if !matches!(url.scheme(), "http" | "https") {
            return malformed();
        }
        let host = match url.host() {
            Some(Host::Domain(d)) => d.trim_end_matches('.').to_string(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => format!("[{ip}]"),
            None => return malformed(),
        };
        if host.is_empty() {
            return malformed();
        }
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let sanitized = format!("{}://{host}{port}{}", url.scheme(), url.path());
        let verdict = if self.blocked.iter().any(|d| under(&host, d)) {
            UrlVerdict::Blocked
        } else if self.allowed.iter().any(|d| under(&host, d)) {
            UrlVerdict::Allowed
        } else {
            UrlVerdict::Unknown
        };
        UrlCheck {
            verdict,
            host,
            sanitized,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> Blocklist {
        Blocklist {
            version: 1,
            blocked: vec!["login-demo.invalid".into()],
            allowed: vec!["example.com".into()],
        }
    }

    #[test]
    fn verdicts_and_label_boundaries() {
        let l = list();
        let v = |u: &str| l.check(u).verdict;
        assert_eq!(v("https://login-demo.invalid/"), UrlVerdict::Blocked);
        assert_eq!(v("https://LOGIN-DEMO.invalid./x"), UrlVerdict::Blocked);
        assert_eq!(v("http://a.b.login-demo.invalid/"), UrlVerdict::Blocked);
        assert_eq!(v("https://login-demo.invalid.evil.example/"), UrlVerdict::Unknown);
        assert_eq!(v("https://evillogin-demo.invalid/"), UrlVerdict::Unknown);
        assert_eq!(v("https://example.com/"), UrlVerdict::Allowed);
        assert_eq!(v("https://www.example.com/path"), UrlVerdict::Allowed);
        assert_eq!(v("https://notexample.com/"), UrlVerdict::Unknown);
        assert_eq!(v("https://unknown.test/"), UrlVerdict::Unknown);
        for bad in [
            "not a url",
            "ftp://login-demo.invalid/",
            "javascript:alert(1)",
            "https://",
            "file:///etc/passwd",
        ] {
            assert_eq!(v(bad), UrlVerdict::Malformed, "{bad}");
        }
    }

    #[test]
    fn sanitizes_userinfo_query_fragment_and_normalizes_idna() {
        let c = list().check("https://user:secret@Login-Demo.Invalid:8443/p/a?token=abc#frag");
        assert_eq!(c.verdict, UrlVerdict::Blocked);
        assert_eq!(c.sanitized, "https://login-demo.invalid:8443/p/a");
        assert!(!c.sanitized.contains("secret") && !c.sanitized.contains("token"));
        let idn = list().check("https://bücher.example.com/");
        assert_eq!(idn.host, "xn--bcher-kva.example.com");
        assert_eq!(idn.verdict, UrlVerdict::Allowed);
    }
}
