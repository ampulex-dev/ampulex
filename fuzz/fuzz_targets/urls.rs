//! URL and cosmetic rules of hostile lists, asked about hostile URLs and pages.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ampulex_filter::url::{RuleTexts, RulesKey};

fuzz_target!(|input: (&str, &str, &str, &str, u16)| {
    let (list, url, source, name, cut) = input;
    let compile = |parts: &[&str]| {
        let mut texts = RuleTexts::default();
        parts.iter().for_each(|part| texts.add(part));
        texts.end_list();
        texts.compile(&RulesKey::default())
    };
    // Lists arrive in parts, which may end anywhere.
    let mut at = usize::from(cut) % (list.len() + 1);
    while !list.is_char_boundary(at) {
        at -= 1;
    }
    let (whole, parts) = (compile(&[list]), compile(&[&list[..at], &list[at..]]));
    assert_eq!(whole.rules, parts.rules, "rules of a list that was cut at byte {at}");

    let engine = whole.into_engine([], None).expect("the engine reads its own format");
    for url in [url, "https://sub.ads.example/banner/1.js?utm_source=x"] {
        for kind in ["script", "document"] {
            engine.check(url, source, kind, "get");
        }
        engine.content_security_policy(url);
        engine.page(url);
        engine.generic_selectors(url, [name, "ad"], [name]);
    }
});
