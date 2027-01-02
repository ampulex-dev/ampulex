//! The host names that search engines and YouTube offer for networks that must
//! not show adult results. Whoever gets the addresses of such a name under the
//! usual one sees the filtered service.
//!
//! An engine belongs here only if it has a name of this kind. Names must be
//! lowercase and without a trailing dot.

use ampulex_protocol::config::YoutubeMode;

/// What follows `www.google.`: <https://www.google.com/supported_domains> and
/// older ones that Google still serves. One text is smaller than a table.
const GOOGLE: &str = "\
    ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co co.ao co.bw co.ck \
    co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th co.tz co.ug co.uk co.uz co.ve \
    co.vi co.za co.zm co.zw com com.af com.ag com.ai com.ar com.au com.bd com.bh com.bn com.bo com.br \
    com.bz com.co com.cu com.cy com.do com.ec com.eg com.et com.fj com.gh com.gi com.gt com.hk com.jm \
    com.kh com.kw com.lb com.ly com.mm com.mt com.mx com.my com.na com.nf com.ng com.ni com.np com.om \
    com.pa com.pe com.pg com.ph com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj \
    com.tr com.tw com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gp gr gy \
    hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn ms mu mv mw ne nl no nr \
    nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tk tl tm tn to tt vg vu ws";

/// What follows `yandex.` and `www.yandex.`.
const YANDEX: &str = "az by co.il com com.am com.ge com.tr de ee eu fi fr kz lt lv md net org pl ru tj tm uz";

fn has_word(text: &str, word: &str) -> bool {
    text.split(' ').any(|known| known == word)
}

/// The name of a search engine with filtered results, for one of its usual names.
pub(crate) fn search_name(host: &str) -> Option<&'static str> {
    if let Some(domain) = host.strip_prefix("www.google.") {
        return has_word(GOOGLE, domain).then_some("forcesafesearch.google.com");
    }
    if let Some(domain) = host.strip_prefix("www.").unwrap_or(host).strip_prefix("yandex.") {
        // Its address is the one for family search in
        // <https://yandex.com/support/search/en/schoolsearch>.
        return has_word(YANDEX, domain).then_some("familysearch.yandex.ru");
    }
    Some(match host {
        "www.bing.com" | "edgeservices.bing.com" => "strict.bing.com",
        "duckduckgo.com" | "www.duckduckgo.com" | "start.duckduckgo.com" => "safe.duckduckgo.com",
        "search.brave.com" => "safesearch.brave.com",
        "www.ecosia.org" => "strict-safe-search.ecosia.org",
        "pixabay.com" => "safesearch.pixabay.com",
        "api.qwant.com" => "safeapi.qwant.com",
        "ya.ru" | "www.ya.ru" => "familysearch.yandex.ru",
        _ => return None,
    })
}

/// The name of YouTube with its restricted mode, for one of its usual names.
pub(crate) fn youtube_name(host: &str, mode: YoutubeMode) -> Option<&'static str> {
    let is_youtube = matches!(
        host,
        "www.youtube.com"
            | "m.youtube.com"
            | "youtubei.googleapis.com"
            | "youtube.googleapis.com"
            | "www.youtube-nocookie.com"
    );
    is_youtube.then_some(match mode {
        YoutubeMode::Strict => "restrict.youtube.com",
        YoutubeMode::Moderate => "restrictmoderate.youtube.com",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_engines_lead_to_their_filtered_name() {
        for (host, expected) in [
            ("www.google.com", Some("forcesafesearch.google.com")),
            ("www.google.de", Some("forcesafesearch.google.com")),
            ("www.google.co.uk", Some("forcesafesearch.google.com")),
            ("www.google.ws", Some("forcesafesearch.google.com")),
            ("www.bing.com", Some("strict.bing.com")),
            ("edgeservices.bing.com", Some("strict.bing.com")),
            ("duckduckgo.com", Some("safe.duckduckgo.com")),
            ("www.duckduckgo.com", Some("safe.duckduckgo.com")),
            ("start.duckduckgo.com", Some("safe.duckduckgo.com")),
            ("search.brave.com", Some("safesearch.brave.com")),
            ("www.ecosia.org", Some("strict-safe-search.ecosia.org")),
            ("pixabay.com", Some("safesearch.pixabay.com")),
            ("api.qwant.com", Some("safeapi.qwant.com")),
            ("yandex.ru", Some("familysearch.yandex.ru")),
            ("www.yandex.com.tr", Some("familysearch.yandex.ru")),
            ("ya.ru", Some("familysearch.yandex.ru")),
            ("www.ya.ru", Some("familysearch.yandex.ru")),
            // Other services, and names that only look alike.
            ("mail.google.com", None),
            ("www.google.", None),
            ("www.google.co", Some("forcesafesearch.google.com")),
            ("www.google.evil", None),
            ("www.google.ad ae", None),
            ("www.google.com.evil.example", None),
            ("www.yandex.example", None),
            ("mail.yandex.ru", None),
            ("www.youtube.com", None),
            ("example.com", None),
            ("", None),
        ] {
            assert_eq!(search_name(host), expected, "{host:?}");
        }
    }

    #[test]
    fn youtube_leads_to_the_chosen_mode() {
        for host in [
            "www.youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "www.youtube-nocookie.com",
        ] {
            assert_eq!(youtube_name(host, YoutubeMode::Strict), Some("restrict.youtube.com"), "{host}");
            let moderate = youtube_name(host, YoutubeMode::Moderate);
            assert_eq!(moderate, Some("restrictmoderate.youtube.com"), "{host}");
        }
        assert_eq!(youtube_name("www.google.com", YoutubeMode::Strict), None);
    }

    #[test]
    fn lists_of_domains_have_no_gaps_or_repetitions() {
        for (name, text) in [("GOOGLE", GOOGLE), ("YANDEX", YANDEX)] {
            let domains: Vec<_> = text.split(' ').collect();
            assert!(!domains.contains(&""), "{name}: two spaces");
            assert!(domains.is_sorted_by(|a, b| a < b), "{name}: expected: sorted, each once");
        }
    }
}
