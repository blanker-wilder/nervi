# Programs embedded in the agent

`dynamips-x86_64` is **Dynamips** (GNS3/dynamips, version in `dynamips.version`), built unmodified and static by
`script/build_dynamips.sh`. It is free software under the **GNU General Public License v2**; the agent starts it as a separate program
and does not link to it.

The binary is **not in this repository**. Build it before a release build:

    script/build_dynamips.sh            # needs cmake, gcc, libelf-dev and the static zlib/zstd/bz2/lzma libraries

Source: https://github.com/GNS3/dynamips/archive/refs/tags/v0.2.25.tar.gz (the version in `dynamips.version`; the script downloads
exactly that). Its licence text is the source's `COPYING`.

For a build without Dynamips (tests, CI, non-Cisco labs), create an empty file instead; the agent then reports that it has none:

    touch crates/nervi-agent/assets/dynamips-x86_64

If you ship an agent binary with Dynamips inside, you distribute Dynamips too: include the GPL-2.0 text and give recipients its source
(the tarball above) as that licence requires.
