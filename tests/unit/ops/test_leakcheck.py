from ops.leakcheck import bad_names, file_secrets, hits, parse_env


def test_only_long_secret_settings_are_collected() -> None:
    env = "# X_TOKEN=commentedoutvalue\nA_PASSWORD=abcdefghijklmnop\nB_TOKEN=short\nHOST=postgres-host-name\nC_KEY='quoted-secret-value'\n"
    assert parse_env(env) == {"A_PASSWORD": "abcdefghijklmnop", "C_KEY": "quoted-secret-value"}


def test_planted_value_is_found() -> None:
    assert hits(b"x PLANTED-50200041271935 y", [b"PLANTED-50200041271935", b"absent-value"]) == 1


def test_secret_files_are_recognised_anywhere_in_a_layer() -> None:
    assert bad_names(["app/.env", "app/secrets/vault_key", "app/x.py"]) == [
        "app/.env",
        "app/secrets/vault_key",
    ]


def test_comment_lines_of_a_secret_file_are_not_secrets() -> None:
    text = "# add with make console-user NAME\nasha:scrypt$long-hash-value\n"
    assert file_secrets(text) == ["asha:scrypt$long-hash-value"]
