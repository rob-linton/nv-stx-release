# Third-party notices

These notices cover third-party materials included in the nv-stx source tree. Their original terms and notices remain with those files. The repository’s first-party licence does not extend to them.

## TiKV Rust client

The [vendored Rust client](vendor/rust/client-rust-547a216/) is based on [tikv/client-rust at `547a216`](https://github.com/tikv/client-rust/tree/547a216fa1a4c2cca5dce5443b04d59e97014774). The TiKV Project Authors distribute the client under the [Apache License, Version 2.0](vendor/rust/client-rust-547a216/LICENSE). The [vendor registry](schemas/workspace/vendored.toml) records the upstream commit and the local tree digest.

nv-stx modified the client’s connection pooling, loopback policy, pessimistic locking, constraint checks, commit handling, lock resolution, test hooks, wait observations and timestamp handling. The [patch series](vendor/rust/client-rust-547a216/.nv-stx/patches/) identifies the affected files and records the changes.

The client includes Protocol Buffer definitions with additional notices.

- [Google API annotations](vendor/rust/client-rust-547a216/proto/include/google/api/annotations.proto) and [HTTP mappings](vendor/rust/client-rust-547a216/proto/include/google/api/http.proto) retain the Google Inc. and Google LLC copyright notices and Apache 2.0 terms.
- [Google Protocol Buffers](vendor/rust/client-rust-547a216/proto/include/google/protobuf/) carries the three-clause BSD terms reproduced below.
- [GoGo Protobuf](vendor/rust/client-rust-547a216/proto/include/gogoproto/gogo.proto) carries the two-clause BSD terms reproduced below.

## OpenTelemetry

The [OTLP metrics subset](vendor/opentelemetry/INDEX.md) contains four protocol definitions from [OpenTelemetry Proto v1.11.1](https://github.com/open-telemetry/opentelemetry-proto/tree/b3f75588eb23c5fca62264edd05d382de49beb1a). Copyright 2019, OpenTelemetry Authors. The [Apache License, Version 2.0](vendor/opentelemetry/upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/LICENSE) and [file checksums](vendor/opentelemetry/SHA256SUMS) accompany those definitions.

## AWS C Auth

The [Signature Version 4 fixtures](tests/scenarios/fixtures/sigv4/aws-signing-test-suite/PROVENANCE.md) contain the header-signing cases from the [AWS C Auth test suite](https://github.com/awslabs/aws-c-auth/tree/3d29adcecf5c032131acee9f4125a636d2aaea6a/tests/aws-signing-test-suite/v4). The project retains the [Apache License, Version 2.0](tests/scenarios/fixtures/sigv4/aws-signing-test-suite/LICENSE) and the original [NOTICE](tests/scenarios/fixtures/sigv4/aws-signing-test-suite/NOTICE).

```text
AWS C Auth
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0.
```

The credential-shaped values in these upstream cases are published test examples.

## Test vector sources

- The [HPKE provenance record](crates/nv-stx-identity/tests/vectors/hpke/SOURCES.txt) identifies the CFRG HPKE test vector, the selected subset and the IETF terms recorded by the project.
- The [ACVP provenance record](crates/nv-stx-kms-core/tests/vectors/acvp/SOURCES.txt) identifies inputs from the NIST ACVP Server project, the selected cases and their checksums.

## External dependencies

The [dependency policy](schemas/workspace/dependency-policy.toml) and [Cargo lockfile](Cargo.lock) record dependencies used by the project. This source inventory covers the material in the repository. A binary distribution needs an inventory of the libraries and other components actually shipped with that build. The NVIDIA and Ubuntu package archives are outside this source distribution.

## Google Protocol Buffers notice

```text
Protocol Buffers - Google's data interchange format
Copyright 2008 Google Inc.  All rights reserved.
https://developers.google.com/protocol-buffers/

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
    * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## GoGo Protobuf notice

```text
Protocol Buffers for Go with Gadgets

Copyright (c) 2013, The GoGo Authors. All rights reserved.
http://github.com/gogo/protobuf

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
