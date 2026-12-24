# Changelog

## [0.2.2](https://github.com/knowttl/shodan-axi/compare/shodan-axi-v0.2.1...shodan-axi-v0.2.2) (2026-12-24)


### Bug Fixes

* keep the 0.1 rules in hosted runs ([#40](https://github.com/knowttl/shodan-axi/issues/40)) ([adfbe6f](https://github.com/knowttl/shodan-axi/commit/adfbe6f486bf73a595ea5cf016936b74e369fb99))

## [0.2.1](https://github.com/knowttl/shodan-axi/compare/shodan-axi-v0.2.0...shodan-axi-v0.2.1) (2026-12-24)


### Bug Fixes

* hide fields whose name holds another secret word after next or has ([#38](https://github.com/knowttl/shodan-axi/issues/38)) ([d306d5d](https://github.com/knowttl/shodan-axi/commit/d306d5daa8e8db3656d83a7c2ebe824d396227ab))

## [0.2.0](https://github.com/knowttl/shodan-axi/compare/shodan-axi-v0.1.2...shodan-axi-v0.2.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* A definite HTTP 401 or 403 in Shodan's JSON error shape to the first write step now returns REFUSED instead of OUTCOME_UNKNOWN, and a write that fails before it is sent returns NOT_SENT, in hosted runs too. A caller that lists the write statuses it accepts, such as Artium, must add both before it upgrades. SHODAN_AXI_READ_ONLY=true still refuses write, probe, stream and search export execution, and no other write setting exists. Notifier arguments stay hidden unless showSecrets: true or SHODAN_AXI_SHOW_SECRETS=1 is set. When notifier list or notifier get hides an argument, one notice on standard error says so.

### Features

* offer hosted scans and label confirmed downloads as writes ([#34](https://github.com/knowttl/shodan-axi/issues/34)) ([9dd994c](https://github.com/knowttl/shodan-axi/commit/9dd994c68a54765db4a88a89b683cbd40fc4510f))
* report refused writes and add one switch for notifier secrets ([#36](https://github.com/knowttl/shodan-axi/issues/36)) ([fa83b42](https://github.com/knowttl/shodan-axi/commit/fa83b42a6068c6fbb88fa52b9705712971af51b3))


### Bug Fixes

* leave Codex config.toml untouched when installing hooks ([#35](https://github.com/knowttl/shodan-axi/issues/35)) ([fbb1f48](https://github.com/knowttl/shodan-axi/commit/fbb1f48235e97fe70f9fddf0474578212dd00ae3))
* shorten the home view path only under the home directory ([#31](https://github.com/knowttl/shodan-axi/issues/31)) ([3269cc8](https://github.com/knowttl/shodan-axi/commit/3269cc8fa8337d3e8f117f8de43a5685c5c4efd9))

## [0.1.2](https://github.com/knowttl/shodan-axi/compare/shodan-axi-v0.1.1...shodan-axi-v0.1.2) (2026-11-10)


### Features

* add supervised hosted writes ([#17](https://github.com/knowttl/shodan-axi/issues/17)) ([c753f88](https://github.com/knowttl/shodan-axi/commit/c753f88a7555ab57f99256c52143b3a8a2439888))

## [0.1.1](https://github.com/knowttl/shodan-axi/compare/shodan-axi-v0.1.0...shodan-axi-v0.1.1) (2026-11-05)


### Features

* add agent session setup and stream output controls ([#12](https://github.com/knowttl/shodan-axi/issues/12)) ([673dd5a](https://github.com/knowttl/shodan-axi/commit/673dd5a85f881c73c7b5f73285d12be8be6b4b20))
* add bounded search exports and dataset listings ([#9](https://github.com/knowttl/shodan-axi/issues/9)) ([58ebd21](https://github.com/knowttl/shodan-axi/commit/58ebd21daaa143e54ee97f23b56ea28e0e5856b5))
* add bounded Shodan and Threatnet streaming ([#10](https://github.com/knowttl/shodan-axi/issues/10)) ([b147900](https://github.com/knowttl/shodan-axi/commit/b147900dfc66b583b589c90aa79f34f7e28e6db6))
* add bounded Shodan investigation commands ([#2](https://github.com/knowttl/shodan-axi/issues/2)) ([92b3585](https://github.com/knowttl/shodan-axi/commit/92b358511c2a8c2991894ff5a215feb18eed41c4))
* add community queries, Trends and Exploits reads ([#3](https://github.com/knowttl/shodan-axi/issues/3)) ([4c4110d](https://github.com/knowttl/shodan-axi/commit/4c4110d634991618c0df74b88bc25d102f5f96f0))
* add confirmed alert and notifier management ([#4](https://github.com/knowttl/shodan-axi/issues/4)) ([2bc79f2](https://github.com/knowttl/shodan-axi/commit/2bc79f2e30e465eff6c7613a95a3220e486ec108))
* add confirmed GeoNet active probes ([#7](https://github.com/knowttl/shodan-axi/issues/7)) ([8dbbdbc](https://github.com/knowttl/shodan-axi/commit/8dbbdbc5329c175b73020a2f6b71330ca1dfacdc))
* add local evidence processing and alert exports ([#8](https://github.com/knowttl/shodan-axi/issues/8)) ([01e8fe6](https://github.com/knowttl/shodan-axi/commit/01e8fe695b763feeebec1d3e4835354fd3bc0bd4))
* add organization inspection and membership management ([#5](https://github.com/knowttl/shodan-axi/issues/5)) ([b6716f8](https://github.com/knowttl/shodan-axi/commit/b6716f8b27b6d45dc0e577a68f04272c423abf52))
* add radar, scan collection and hosted stream worker ([#11](https://github.com/knowttl/shodan-axi/issues/11)) ([337b226](https://github.com/knowttl/shodan-axi/commit/337b226edf47df463d30ecc81b16a16b12d8ec82))
* add scan workflows and public read schemas ([#6](https://github.com/knowttl/shodan-axi/issues/6)) ([b6ec208](https://github.com/knowttl/shodan-axi/commit/b6ec20830671c550dfa3d9da8674fe3bd2f82c51))
* add Shodan account CLI with credential profiles ([#1](https://github.com/knowttl/shodan-axi/issues/1)) ([0d2eaea](https://github.com/knowttl/shodan-axi/commit/0d2eaea7415b4183deed45c3683514c8335ee45d))


### Bug Fixes

* preserve vendor error details and accept null notifier descriptions ([#14](https://github.com/knowttl/shodan-axi/issues/14)) ([6069c9a](https://github.com/knowttl/shodan-axi/commit/6069c9a9201cf68f33691aa127d7813c6b44291f))
* synchronize package and CLI versions with release-please ([#13](https://github.com/knowttl/shodan-axi/issues/13)) ([ee2b0ee](https://github.com/knowttl/shodan-axi/commit/ee2b0ee9f18fd19499c35e047a42112974a90a37))
