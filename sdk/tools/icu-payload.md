# ICU payload

The first-stage image requires the architecture-matched ICU 72.1 payload from
the `icu-72.1-1` release. Configure downloads and verifies that release asset by
default.

For an offline configure, download the release zips in advance and pass their
absolute paths as CMake cache entries:

```text
-DICU_PAYLOAD=/path/to/libernt-icu-72.1-1-<arch>.zip
-DICU_WOW64_PAYLOAD=/path/to/libernt-icu-72.1-1-i386.zip
```

`ICU_WOW64_PAYLOAD` is required only when `ENABLE_WOW64` is enabled and the
native architecture is not i386. Local files must match the pinned release
hashes and the same PE machine, minimum-size, manifest, and export checks as a
downloaded payload.
