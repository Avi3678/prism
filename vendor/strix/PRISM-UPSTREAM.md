# Added by Prism (2026). Copyright 2026 Prism AI. Licensed under the Apache License, Version 2.0.

This folder is a copy of Strix, Copyright 2025 OmniSecure Inc., licensed under the Apache License, Version 2.0 (see LICENSE
in this folder). Upstream ships no NOTICE file. The Apache licence grants no trademark rights: Prism does not use the
upstream name or logo as its own branding.

## Pin

| What | Value |
|---|---|
| Repository | https://github.com/usestrix/strix |
| Tag | v1.7.1 |
| Commit | 685bbc8138d35fc9fe378ac37ec0d9198b9c46a3 |
| Tree | 07610ee07bbe1cee053f34362964c7816ecc9487 (550 tracked files, 3 of them executable) |
| Imported | 2026-11-29 |
| Matching sandbox image | ghcr.io/usestrix/strix-sandbox:1.4.1 (the default of STRIX_IMAGE in strix/config/settings.py) |

The import is the commit "Import Strix v1.7.1 unmodified". It holds the upstream tree byte for byte and nothing else:

```
git rev-parse <import commit>:vendor/strix      # 07610ee07bbe1cee053f34362964c7816ecc9487
git ls-tree -r <import commit> vendor/strix | wc -l      # 550
```

The sandbox image digest is not recorded yet: it needs a pull of the image, which has not been done.

Prism never builds or publishes the sandbox image, and never pulls it for you. The image bundles third-party tools under
their own licences, including a proxy (Caido) whose CLI is free to use but not open source.

## Rules

- Do not reformat anything in this folder. Do not run a formatter or a linter's fixer over it.
- Change an upstream file only when there is no other way, mark it on its first line, and record it in PRISM-CHANGES.md.
- A file Prism adds here starts with the "Added by Prism" line.

## Updating to a newer upstream tag

Pristine imports form their own chain of commits, so an ordinary 3-way merge carries Prism's changes forward. For a new
tag, for example v1.8.0, with a read-only clone of upstream at that tag (read it, never run it):

```
git switch -c strix-up-1.8.0 <the import commit, or the previous strix-up-* tip>
git rm -rq vendor/strix && mkdir -p vendor/strix
git -C <upstream clone> archive v1.8.0 | tar -x -C vendor/strix
git add -f vendor/strix && git commit -m "Import Strix v1.8.0 unmodified (<sha>)"
test "$(git rev-parse HEAD:vendor/strix)" = "$(git -C <upstream clone> rev-parse 'v1.8.0^{tree}')" && echo byte-for-byte
git switch -c chore/strix-1.8.0 main && git merge strix-up-1.8.0
```

`git add -f` matters: the upstream .gitignore and this repository's ignore rules must not drop a file.

After the merge, read upstream's diff of the files Prism depends on (strix/tools/reporting/tool.py,
strix/tools/proxy/tools.py, strix/tools/proxy/caido_api.py, strix/report/state.py, strix/core/paths.py,
strix/config/settings.py for the image tag and the environment names, strix/interface/main.py,
strix/interface/update_check.py, strix/telemetry/). Run the tests, then update VERSION, COMMIT and IMAGE in
scanner/src/prism_scanner/engines/strix.py, the pin above and the anchors in PRISM-CHANGES.md.
