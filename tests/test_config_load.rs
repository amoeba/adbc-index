use adbc_index::config;
use std::path::PathBuf;

#[test]
fn test_load_drivers_toml() {
    let config_path = PathBuf::from("drivers.toml");
    let cfg = config::load_config(&config_path).expect("Failed to load config");
    let drivers = cfg.drivers;

    println!("\nLoaded {} drivers:", drivers.len());
    for driver in &drivers {
        println!("  - {}: {} source(s)", driver.name, driver.sources.len());
        for (i, source) in driver.sources.iter().enumerate() {
            println!("    Source {}: {:?}", i + 1, source);
        }
        if let Some(ref version_req) = driver.version_req {
            println!("    Version requirement: {}", version_req);
        }
    }

    // Find duckdb driver and verify it has version requirement
    let duckdb = drivers.iter().find(|d| d.name == "duckdb");
    assert!(duckdb.is_some(), "DuckDB driver not found");

    let duckdb = duckdb.unwrap();
    assert!(
        duckdb.version_req.is_some(),
        "DuckDB should have version requirement"
    );
    assert!(
        duckdb.artifact_filter.is_some(),
        "DuckDB should have artifact filter"
    );

    let version_req = duckdb.version_req.as_ref().unwrap();
    println!("\nDuckDB version requirement: {}", version_req);

    // Test that it matches expected versions
    assert!(
        version_req.matches(&semver::Version::parse("0.8.0").unwrap()),
        "Should match 0.8.0"
    );
    assert!(
        version_req.matches(&semver::Version::parse("1.4.0").unwrap()),
        "Should match 1.4.0"
    );
    assert!(
        !version_req.matches(&semver::Version::parse("0.7.1").unwrap()),
        "Should not match 0.7.1"
    );

    println!("✓ DuckDB version filtering configured correctly!");

    // Test artifact filter
    let artifact_filter = duckdb.artifact_filter.as_ref().unwrap();
    println!("DuckDB artifact filter: {:?}", artifact_filter);

    assert!(
        duckdb.matches_artifact("libduckdb-osx-universal.zip"),
        "Should match libduckdb zip"
    );
    assert!(
        duckdb.matches_artifact("libduckdb-linux-amd64.zip"),
        "Should match libduckdb zip"
    );
    assert!(
        duckdb.matches_artifact("duckdb-shared-libs-linux-amd64.tar.gz"),
        "Should match duckdb-shared-libs (2.0.0+ naming)"
    );
    assert!(
        duckdb.matches_artifact("duckdb-shared-libs-osx-universal.tar.gz"),
        "Should match duckdb-shared-libs (2.0.0+ naming)"
    );
    assert!(
        !duckdb.matches_artifact("duckdb_cli-osx-universal.zip"),
        "Should not match CLI"
    );
    assert!(
        !duckdb.matches_artifact("duckdb_jdbc.jar"),
        "Should not match JDBC"
    );
    assert!(
        !duckdb.matches_artifact("duckdb-cli-linux-amd64.tar.gz"),
        "Should not match CLI (2.0.0+ naming)"
    );
    assert!(
        !duckdb.matches_artifact("duckdb-static-libs-linux-amd64.tar.gz"),
        "Should not match static libs"
    );

    println!("✓ DuckDB artifact filtering configured correctly!");
}

#[test]
fn test_pypi_only_arrow_adbc_drivers_have_repo() {
    let cfg = config::load_config(&PathBuf::from("drivers.toml")).expect("Failed to load config");
    for name in ["flightsql", "postgresql", "sqlite"] {
        let driver = cfg
            .drivers
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} driver not found"));
        assert_eq!(
            driver.repo,
            Some(("apache".to_string(), "arrow-adbc".to_string())),
            "{name} should point at apache/arrow-adbc"
        );
    }
}
