use crate::{parse::MAXIMUM_CONFIG_BYTES, parse_config_str, Config, UiOptions};

#[test]
fn ui_defaults_are_inert_and_all_three_strings_are_retained() {
    let defaults = parse_config_str("{}").unwrap();
    assert_eq!(defaults.controller.ui, UiOptions::default());
    assert!(defaults.controller.ui.is_inert());

    let options = UiOptions {
        path: "synthetic-ui/./assets/../public".into(),
        name: "nested/./dashboard/../dashboard".into(),
        url: "private-url,not-parsed\n\t\0?token=ui-sentinel".into(),
    };
    let yaml = format!(
        "external-ui: {}external-ui-name: {}external-ui-url: {}",
        serde_yaml::to_string(&options.path).unwrap(),
        serde_yaml::to_string(&options.name).unwrap(),
        serde_yaml::to_string(&options.url).unwrap(),
    );
    let config = parse_config_str(&yaml).unwrap();
    assert_eq!(config.controller.ui, options);
    assert!(!config.controller.ui.is_inert());
    for ui in [
        UiOptions {
            url: "unused,private-url".into(),
            ..UiOptions::default()
        },
        UiOptions::default(),
    ] {
        assert!(ui.is_inert());
    }
    assert!(!UiOptions {
        name: "nested/dashboard".into(),
        ..UiOptions::default()
    }
    .is_inert());
}

#[test]
fn ui_debug_redacts_path_name_and_url_at_every_config_layer() {
    let ui = UiOptions {
        path: "private-ui-path".into(),
        name: "private-ui-name".into(),
        url: "https://private-user:private-password@example.test/?private-query".into(),
    };
    let mut config = Config::default();
    config.controller.ui = ui.clone();
    for debug in [
        format!("{ui:?}"),
        format!("{:?}", config.controller),
        format!("{config:?}"),
    ] {
        for private in [
            "private-ui-path",
            "private-ui-name",
            "private-user",
            "private-password",
            "private-query",
        ] {
            assert!(!debug.contains(private));
        }
    }
}

#[test]
fn ui_fields_require_yaml_strings_without_echoing_malformed_values() {
    for key in ["external-ui", "external-ui-name", "external-ui-url"] {
        for value in [
            "123",
            "true",
            "null",
            "[]",
            "{}",
            "[private-ui-sentinel]",
            "{private-ui-sentinel: true}",
        ] {
            let error = parse_config_str(&format!("{key}: {value}")).unwrap_err();
            assert!(!error.to_string().contains("private-ui-sentinel"));
            assert!(!format!("{error:?}").contains("private-ui-sentinel"));
        }
        assert!(parse_config_str(&format!("{key}: ''")).is_ok());
    }
}

#[test]
fn ui_local_names_allow_nested_cleanable_and_unix_literal_components() {
    for value in [
        "",
        ".",
        "./",
        "nested/dashboard",
        "nested/../dashboard",
        "nested/..",
        "nested//./dashboard/",
        "dashboard name",
        "C:dashboard",
        "dashboard\\asset",
        "dashboard\n\0",
    ] {
        let mut config = Config::default();
        config.controller.ui.name = value.into();
        assert!(config.validate().is_ok());
        let yaml = format!(
            "external-ui-name: {}",
            serde_yaml::to_string(value).unwrap()
        );
        assert_eq!(parse_config_str(&yaml).unwrap().controller.ui.name, value);
    }
    for value in ["..", "../dashboard", "nested/../../dashboard", "/dashboard"] {
        let mut config = Config::default();
        config.controller.ui.name = value.into();
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("external-ui-name"));
        assert!(!error.to_string().contains("dashboard"));
        let yaml = format!(
            "external-ui-name: {}",
            serde_yaml::to_string(value).unwrap()
        );
        assert!(parse_config_str(&yaml).is_err());
    }
}

#[test]
fn ui_path_validation_is_lexical_and_absolute_containment_waits_for_runtime() {
    for value in [
        "",
        ".",
        "nested/../synthetic-ui-does-not-exist",
        "/synthetic-ui-run-root-does-not-exist/assets",
        "/synthetic-ui/../assets",
        "synthetic-ui\n\0",
    ] {
        let mut config = Config::default();
        config.controller.ui.path = value.into();
        assert!(config.validate().is_ok());
        let yaml = format!("external-ui: {}", serde_yaml::to_string(value).unwrap());
        assert_eq!(parse_config_str(&yaml).unwrap().controller.ui.path, value);
    }
    for value in ["..", "../private-ui-path", "nested/../../private-ui-path"] {
        let mut config = Config::default();
        config.controller.ui.path = value.into();
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("external-ui"));
        assert!(!error.to_string().contains("private-ui-path"));
    }
}

#[test]
fn ui_uses_the_existing_document_budget_instead_of_new_field_caps() {
    let mut config = Config::default();
    config.controller.ui = UiOptions {
        path: "p".repeat(8192),
        name: "n".repeat(2048),
        url: "u".repeat(MAXIMUM_CONFIG_BYTES - 8192 - 2048),
    };
    config.validate().unwrap();
    config.controller.ui.url.push('u');
    let error = config.validate().unwrap_err();
    assert!(error.to_string().contains("4 MiB"));
    assert!(!error.to_string().contains("uuu"));

    let url = "u".repeat(16384);
    let config = parse_config_str(&format!("external-ui-url: '{url}'")).unwrap();
    assert_eq!(config.controller.ui.url, url);
}
