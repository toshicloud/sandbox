use super::*;


    const V4_ONLY: &[&str] = &["127.0.0.1", "localhost"];
    const V4_AND_V6: &[&str] = &["127.0.0.1", "localhost", "[::1]"];

    #[test]
    fn proxy_port_takes_only_the_hosts_it_is_given() {
        for url in ["http://127.0.0.1:3128", "localhost:3128", "http://localhost:3128/x"] {
            assert_eq!(proxy_port(url, V4_ONLY, "off"), Ok(3128), "{url}");
        }
        assert_eq!(proxy_port("http://[::1]:3128/", V4_AND_V6, "off"), Ok(3128));
        assert_eq!(proxy_port("http://[::1]:3128", V4_ONLY, "off"), Err("off".to_string()));
        assert_eq!(proxy_port("http://10.0.0.2:3128", V4_AND_V6, "off"), Err("off".to_string()));
        for url in ["http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:x", "http://127.0.0.1:70000"] {
            assert_eq!(proxy_port(url, V4_AND_V6, "off"), Err("names no port".to_string()), "{url}");
        }
    }

    #[test]
    fn a_double_star_pattern_loses_its_trailing_slashes() {
        assert_eq!(path_spec("**/secrets/"), Ok("**/secrets".to_string()));
        assert_eq!(path_spec("**/secrets//"), Ok("**/secrets".to_string()));
        assert_eq!(path_spec("**/secrets/**"), Ok("**/secrets/**".to_string()));
        assert_eq!(path_spec("/work/repo/.env/"), Ok("/work/repo/.env".to_string()));
        assert!(path_spec("**/a/../b").is_err());
        assert!(path_spec("relative").is_err());
    }

    #[test]
    fn absolute_and_clean_refuse_what_no_rule_could_match() {
        assert_eq!(absolute("/"), Ok("/".to_string()));
        assert_eq!(absolute("///"), Ok("/".to_string()));
        assert_eq!(absolute("/a/b//"), Ok("/a/b".to_string()));
        assert_eq!(absolute("a/b"), Err("isn't an absolute path".to_string()));
        for bad in ["/a//b", "/a/./b", "/a/..", "/a\0b"] {
            assert!(absolute(bad).is_err(), "{bad:?}");
        }
        assert_eq!(clean("a/b"), Ok(()));
        assert_eq!(clean("a\0"), Err("holds a NUL".to_string()));
        assert_eq!(clean("a//b"), Err("has an empty, . or .. name".to_string()));
        assert_eq!(env_path("/tmp/x/"), Ok("/tmp/x".to_string()));
        assert_eq!(host_path("/tmp/x/"), Ok("/tmp/x".to_string()));
        assert!(env_path("").is_err() && host_path("x").is_err());
    }

    #[test]
    fn rooted_and_lexical_policies_share_apfs_case_firmlink_and_exception_parity() {
        let denies: Vec<String> = ["/work/u/.ssh", "**/.env", "**/.env.*", "**/café", "**/a\u{301}\u{323}", "**/한글"]
            .map(str::to_owned).into();
        let exceptions: Vec<String> = vec!["/work/u/.ssh/known_hosts".into(), "/work/u/proj/.env.example".into()];
        let root = Path::new("/work/u/proj");
        let rooted_apfs = RootedReadRules::new(&denies, &exceptions, root, MatchMode::Apfs, None);
        let lexical_apfs = LexicalReadPolicy::new(&denies, &exceptions, MatchMode::Apfs);
        let rooted_exact = RootedReadRules::new(&denies, &exceptions, root, MatchMode::Exact, None);
        let lexical_exact = LexicalReadPolicy::new(&denies, &exceptions, MatchMode::Exact);

        for denied in [
            "/WORK/u/.SSH/id_rsa",
            "/System/Volumes/Data/work/u/.ssh/id_rsa",
            "/System/Volumes/Data/WORK/u/.SSH/id_rsa",
            "/WORK/u/proj/.ENV",
            "/work/u/proj/.Env.local",
            "/work/u/proj/.e\u{200b}nv",
            "/work/u/proj/cafe\u{301}",
            "/work/u/proj/CAFÉ",
            "/work/u/proj/a\u{323}\u{301}",
            "/work/u/proj/\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}",
            "/work/u/.ssh/KNOWN_HOSTS",
            "/work/u/proj/.ENV.EXAMPLE",
        ] {
            assert!(rooted_apfs.denies(Path::new(denied)), "rooted APFS must deny {denied}");
            assert!(lexical_apfs.denies(&fold_path(denied)), "lexical APFS must deny {denied}");
        }
        for allowed in [
            "/work/u/.ssh/known_hosts",
            "/System/Volumes/Data/work/u/.ssh/known_hosts",
            "/work/u/proj/.env.example",
            "/System/Volumes/Data/work/u/proj/.env.example",
            "/System/Volumes/Data2/work/u/.ssh/id_rsa",
            "/work/u/proj/cafe",
        ] {
            assert!(!rooted_apfs.denies(Path::new(allowed)), "rooted APFS must allow {allowed}");
            assert!(!lexical_apfs.denies(&fold_path(allowed)), "lexical APFS must allow {allowed}");
        }
        // Exact mode leaves case-differing paths un-denied on both evaluators.
        assert!(!rooted_exact.denies(Path::new("/work/u/proj/.ENV")));
        assert!(!lexical_exact.denies("/work/u/proj/.ENV"));
        assert!(rooted_exact.denies(Path::new("/work/u/proj/.env")));
        assert!(lexical_exact.denies("/work/u/proj/.env"));
    }

    #[test]
    fn apfs_fold_and_tmpdir_validation_handle_unicode_and_shared_roots() {
        assert_eq!(apfs_fold_path("/SYSTEM/VOLUMES/DATA"), "/");
        assert_eq!(apfs_fold_path("ßẞςİ"), "ssssσi\u{307}");
        assert_eq!(apfs_fold_path("Á\u{327}\u{323}"), "a\u{327}\u{323}\u{301}");
        let lexical = |p: &Path| vec![p.components().collect::<PathBuf>()];
        let homes = [PathBuf::from("/acct/u")];
        assert_eq!(session_tmpdir_with(Some("/acct/u/.cache/toshi-s1"), homes.clone(), lexical), Some("/acct/u/.cache/toshi-s1"));
        for bad in ["/", "/tmp", "/var/tmp", "/acct/u", "/acct/u/.cache", "/tmp/s1/../x", "rel", "/tmp/a\0b"] {
            assert_eq!(session_tmpdir_with(Some(bad), homes.clone(), lexical), None, "{bad:?}");
        }
    }

    #[test]
    fn rooted_write_rules_honors_exact_exceptions_and_never_exempts_protected_paths() {
        let root = Path::new("/work/proj");
        let write_denies: Vec<String> = [
            "**/.git/hooks/**",
            "**/.toshi/**",
            "**/AGENTS.md",
            "**/.github/skills/**",
        ]
        .map(str::to_owned)
        .into();
        let protected: Vec<String> = ["**/.git/hooks/**", "**/.toshi/**"].map(str::to_owned).into();
        let exceptions: Vec<String> = [
            "/work/proj/AGENTS.md",
            "/work/proj/.github/skills/foo/SKILL.md",
            "/work/proj/.git/hooks/pre-commit",
            "/work/proj/.toshi/agent.json",
            "/work/proj/**/AGENTS.md",
            "AGENTS.md",
        ]
        .map(str::to_owned)
        .into();

        let exact = RootedWriteRules::new(&write_denies, &protected, &exceptions, root, MatchMode::Exact, None);
        let apfs = RootedWriteRules::new(&write_denies, &protected, &exceptions, root, MatchMode::Apfs, None);

        assert!(!exact.denies(Path::new("/work/proj/AGENTS.md")));
        assert!(!exact.denies(Path::new("/work/proj/.github/skills/foo/SKILL.md")));
        assert!(!apfs.denies(Path::new("/System/Volumes/Data/work/proj/AGENTS.md")));
        for denied in [
            "/work/proj/other/AGENTS.md",
            "/work/proj/AGENTS.md/child",
            "/work/proj/.github/skills/bar/SKILL.md",
            "/work/proj/.git/hooks/pre-commit",
            "/work/proj/.toshi/agent.json",
        ] {
            assert!(exact.denies(Path::new(denied)), "exact must deny {denied}");
            assert!(apfs.denies(Path::new(denied)), "apfs must deny {denied}");
        }
        assert!(apfs.denies(Path::new("/work/proj/AGENTS.MD")), "case-folded exception must stay denied");
        assert!(apfs.denies(Path::new("/work/proj/.GIT/hooks/pre-commit")));
    }

    #[test]
    fn read_lists_digest_and_lexical_writable_roots_are_deterministic() {
        let a = read_lists_digest(&["ab".into()], &["c".into()]);
        let b = read_lists_digest(&["a".into()], &["bc".into()]);
        let c = read_lists_digest(&["ab".into()], &["c".into()]);
        assert_eq!(a, c);
        assert_ne!(a, b);
        assert_eq!(a, read_lists_digest(&["ab".into()], &["c".into()]));

        let roots = vec!["~/proj".to_owned()];
        assert!(within_writable_roots_lexical(&[], None, "/anywhere", None));
        assert!(within_writable_roots_lexical(&roots, None, "/acct/u/proj/src/a.rs", Some("/acct/u")));
        assert!(!within_writable_roots_lexical(&roots, None, "/acct/u/other", Some("/acct/u")));
        assert!(within_writable_roots_lexical(
            &roots,
            Some("/acct/u/.cache/s1"),
            "/acct/u/.cache/s1/file",
            Some("/acct/u"),
        ));
        assert_eq!(
            literal_prefix_with("~/proj/**/*.rs", Path::new("/w"), Some(Path::new("/acct/u"))),
            Some(PathBuf::from("/acct/u/proj/")),
        );
    }
