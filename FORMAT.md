# `sunless.watcher` JSON lines, version 1

`monitor --export FILE` writes one JSON object per line, in UTF-8, with `\n` line endings. It refuses to write over an existing file. Every record has `type` and `seq`, which runs 1, 2, 3, … in file order. The first record is always `session` and the last is `stats`, unless the monitor was killed. Times are UTC in the form `YYYY-MM-DDTHH:MM:SS.fffffffZ`, with the seven fractional digits Windows records, or `null` when unknown.

The file is local evidence: it contains the host name, image names and full paths. Share it only on purpose.

## `session`

| Field | Meaning |
| --- | --- |
| `format`, `version` | `"sunless.watcher"`, `1` |
| `time` | When monitoring started |
| `tool` | `win32-process-monitor <version>` |
| `host` | DNS host name of the machine |
| `boot_id`, `boot_id_basis` | `boot-<n>` from the kernel's boot counter (`boot_counter`). If that is unreadable, `bt-<minutes since 1970>` of the boot time (`boot_time`), which a clock change can shift |
| `source` | `etw` (event-driven, needs elevation) or `snapshot` (least privilege) |
| `interval_ms` | Snapshot interval; `0` for ETW |
| `hash`, `signature` | Whether images are hashed and their signatures checked |
| `rules` | IDs of the active rules |
| `fallback_reason` | Present when `auto` could not use ETW, for example `etw_access_denied` |

## `process_start`

| Field | Meaning |
| --- | --- |
| `process_id` | Instance ID `<boot_id>.<pid>.<creation time in 100 ns units>`. It is unique within a boot even when Windows reuses the PID. If the creation time could not be read, it is `<boot_id>.<pid>.o<n>` |
| `pid`, `ppid` | As reported by Windows |
| `parent_id` | The parent's `process_id`, or `null` |
| `parent_link` | `resolved`: an instance with that PID started first and was still running. `pid_reused`: the PID now belongs to a later process. `exited_before`: the only candidate had already exited. `not_observed`: no instance with that PID was seen. `none`: no parent PID |
| `created` | Kernel creation time |
| `time_quality` | `exact` (kernel creation time) or `observed` (creation time unreadable; only `observed` is known) |
| `observed` | When the monitor saw the process. In snapshot mode this can be up to one interval after `created` |
| `baseline` | `true` for processes already running when monitoring began. Rules are not evaluated for them |
| `name`, `path` | Image file name and full path (`path` is empty if it could not be read) |
| `hash_status`, `sha256` | With `--hash`: `computed` (with `sha256`), `too_large`, `unreadable` |
| `signature`, `signature_kind`, `signer` | With `--signature`: `valid`, `unsigned`, `untrusted`, `invalid` or `error`; `embedded` or `catalog`; the leaf certificate's subject. Checked offline: no revocation lookups, cache-only retrieval |

## `process_end`

| Field | Meaning |
| --- | --- |
| `process_id`, `pid` | The instance that ended |
| `exited` | Exit time |
| `time_quality` | `exact` (kernel exit time) or `observed` (the process was found missing; it ended between two snapshots) |
| `exit_code` | When readable |
| `lifetime_ms` | When both times are exact |

## `alert`

A rule matched a new process. This is a **detection for review, not a confirmed incident.**

| Field | Meaning |
| --- | --- |
| `time` | The process's creation time, else when it was observed |
| `rule`, `severity`, `description` | From the rules file |
| `assessment` | Always `detected` |
| `process_id` | The process that matched |
| `reason` | The conditions that matched, in words |
| `ancestry`, `ancestry_ids` | Ancestor names and instance IDs, nearest first. The chain stops at the first unresolved link |

## `note`

`code` is from a fixed vocabulary: `snapshot_incomplete`, `baseline_incomplete`.

## `stats`

`duration_ms`, `cpu_ms` (the monitor's own kernel and user time), `peak_working_set_bytes`, `starts`, `ends`, `alerts`, `queue_dropped` (events dropped because the 65,536-entry queue was full), `queue_high_water`, `source_events_lost` (reported by ETW), `images_examined`, `image_cache_hits`, `live_instances`, `retained_instances`.

## Compatibility

Readers must ignore unknown fields and unknown record types. A change that removes or redefines a field increments `version`.
