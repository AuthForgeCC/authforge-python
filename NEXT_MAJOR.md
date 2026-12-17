# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- `self_ban()` raises `AuthForgeError` for a server rejection, where it raises a plain `ValueError(code)` today, so the code is `exc.code` as everywhere else. Today the code of a `rate_limited` the server explained is only the text before the first colon of `str(exc)`. Breaking for an app that tells a server rejection from a network failure by the exception type.
