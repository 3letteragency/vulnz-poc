# Pinned sources

All files in this directory are fetched from the upstream tags used by the PoC
and are not modified.

| File | Upstream URL | Tag / version |
|---|---|---|
| `6.1.5/emqx_authn_utils.erl` | `https://raw.githubusercontent.com/emqx/emqx/6.1.5/apps/emqx_auth/src/emqx_authn/emqx_authn_utils.erl` | 6.1.5 |
| `6.1.5/emqx_authn_scram_mnesia.erl` | `https://raw.githubusercontent.com/emqx/emqx/6.1.5/apps/emqx_auth_mnesia/src/emqx_authn_scram_mnesia.erl` | 6.1.5 |
| `6.1.6/emqx_authn_utils.erl` | `https://raw.githubusercontent.com/emqx/emqx/6.1.6/apps/emqx_auth/src/emqx_authn/emqx_authn_utils.erl` | 6.1.6 |
| `6.1.6/emqx_authn_scram_mnesia.erl` | `https://raw.githubusercontent.com/emqx/emqx/6.1.6/apps/emqx_auth_mnesia/src/emqx_authn_scram_mnesia.erl` | 6.1.6 |
| `emqx_utils_scram.erl` | `https://raw.githubusercontent.com/emqx/emqx/6.1.5/apps/emqx_utils/src/emqx_utils_scram.erl` | 6.1.5, unchanged in 6.1.6 |
| `sasl_auth_scram.erl` | `https://repo.hex.pm/tarballs/sasl_auth-2.3.3.tar` (`contents.tar.gz`) | sasl_auth 2.3.3 |
| `LICENSE.sasl_auth` | same tarball | Apache-2.0 |

EMQX pins `sasl_auth` 2.3.3 in `mix.exs`
(`{:sasl_auth, "2.3.3", override: true}`) at both tags.

Verify with `sha256sum -c fetch/SHA256SUMS` from the package root.
