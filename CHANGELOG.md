# Changelog

## [0.3.3](https://github.com/MirzaAhzam/applock/compare/v0.3.2...v0.3.3) (2026-11-28)


### Bug Fixes

* **agent,lockui,manager:** hide agent console, fix Lock UI size, async unlock, locked filter ([#32](https://github.com/MirzaAhzam/applock/issues/32)) ([81f7958](https://github.com/MirzaAhzam/applock/commit/81f7958bb38d3c5e693d5956f52616b62dcc92b6))

## [0.3.2](https://github.com/MirzaAhzam/applock/compare/v0.3.1...v0.3.2) (2026-11-28)


### Bug Fixes

* **service,agent,lockui:** fix multi-process suspend and center Lock UI ([#30](https://github.com/MirzaAhzam/applock/issues/30)) ([01693a7](https://github.com/MirzaAhzam/applock/commit/01693a7815856d0fd6e12060d86268bc559e0527))

## [0.3.1](https://github.com/MirzaAhzam/applock/compare/v0.3.0...v0.3.1) (2026-11-28)


### Bug Fixes

* **service,agent,lockui:** show Lock UI on ETW freeze and close after 3 wrong tries ([#28](https://github.com/MirzaAhzam/applock/issues/28)) ([de3bdf7](https://github.com/MirzaAhzam/applock/commit/de3bdf7eced50695c48f408d2b4187bae60bb478))

## [0.3.0](https://github.com/MirzaAhzam/applock/compare/v0.2.0...v0.3.0) (2026-11-28)


### Features

* **agent,docs:** add emergency exit shortcut and update README ([#27](https://github.com/MirzaAhzam/applock/issues/27)) ([fccbc9b](https://github.com/MirzaAhzam/applock/commit/fccbc9b5eab58b4bffc0584a6cf5fd65f2942781))
* **cli:** support --version and -V on all binaries ([#26](https://github.com/MirzaAhzam/applock/issues/26)) ([c8c2d8a](https://github.com/MirzaAhzam/applock/commit/c8c2d8a5d4d3eedb245456d5aba8cf475a061c7c))
* **core,service,manager:** add local rotated activity log ([#23](https://github.com/MirzaAhzam/applock/issues/23)) ([2c298ea](https://github.com/MirzaAhzam/applock/commit/2c298eae72e33a0b5e813f7970f5a6f5e6383ea7))
* **lockui,agent:** scope lock overlay to target window bounds ([#18](https://github.com/MirzaAhzam/applock/issues/18)) ([3b6a36b](https://github.com/MirzaAhzam/applock/commit/3b6a36b7f822e58181e424ee49e8ccf8455a5f5b))
* **manager,sys:** add installed apps discovery, icons, and instant lock toggles ([#20](https://github.com/MirzaAhzam/applock/issues/20)) ([2737439](https://github.com/MirzaAhzam/applock/commit/2737439088a99875b067dba88b3334fed62a88a1))
* **service,manager,ipc:** wire per-app grace period mode ([#22](https://github.com/MirzaAhzam/applock/issues/22)) ([fe258b8](https://github.com/MirzaAhzam/applock/commit/fe258b8a4247792ef3c6b95ac737d24886910b14))
* **service,manager:** remove default PIN and add first-run setup ([#24](https://github.com/MirzaAhzam/applock/issues/24)) ([152399d](https://github.com/MirzaAhzam/applock/commit/152399df82aa2743c88e9353ff84201287b2e120))


### Bug Fixes

* **agent,lockui:** relaunch lock UI on unexpected exit ([#25](https://github.com/MirzaAhzam/applock/issues/25)) ([3cd21b7](https://github.com/MirzaAhzam/applock/commit/3cd21b7aee85314f2f2477436541a8c3bc17c524))
* **service,sys:** add Windows SCM service dispatcher ([#21](https://github.com/MirzaAhzam/applock/issues/21)) ([9959976](https://github.com/MirzaAhzam/applock/commit/99599763f1c61f262826545cf1bb99dc3ac4446f))

## [0.2.0](https://github.com/MirzaAhzam/applock/compare/v0.1.0...v0.2.0) (2026-11-27)


### Features

* **agent:** add 55% black privacy dim overlay and wire lockui ([#9](https://github.com/MirzaAhzam/applock/issues/9)) ([70a6afd](https://github.com/MirzaAhzam/applock/commit/70a6afd2bd95cb0d8d1cb8c1ab8dea74ef9749f6))
* **core:** implement Argon2id auth, lockout, DPAPI config, and named-pipe IPC ([#6](https://github.com/MirzaAhzam/applock/issues/6)) ([c65b80d](https://github.com/MirzaAhzam/applock/commit/c65b80d87cf2ab25e15724222f97f5c5c7953fb4))
* **installer:** add Inno Setup secure installer and xtask package ([#11](https://github.com/MirzaAhzam/applock/issues/11)) ([3a3439f](https://github.com/MirzaAhzam/applock/commit/3a3439fccbd379386568752a3a6a002c7c6c526e))
* **lockui:** add Slint lock screen and English/Urdu i18n ([#8](https://github.com/MirzaAhzam/applock/issues/8)) ([5427a1d](https://github.com/MirzaAhzam/applock/commit/5427a1d3367e058b4665c35d755397415b52ee64))
* **manager:** add Slint Manager UI, i18n, and service IPC ([#10](https://github.com/MirzaAhzam/applock/issues/10)) ([8ed3570](https://github.com/MirzaAhzam/applock/commit/8ed3570098d5af82caedd7bfa473862281fcd57f))
* **service:** wire Argon2id auth, DPAPI config, lockout, and named-pipe IPC ([#7](https://github.com/MirzaAhzam/applock/issues/7)) ([4337efc](https://github.com/MirzaAhzam/applock/commit/4337efcc1a20ab8f2ab9ed706c57d8026df4369a))
* **sys:** hide frozen windows and show 55% black dim overlay ([#5](https://github.com/MirzaAhzam/applock/issues/5)) ([e813b72](https://github.com/MirzaAhzam/applock/commit/e813b72113bd0384b045957e4d615f315546f1b3))
* **sys:** implement M0 ETW, freeze/resume, WinEventHook, and headless benchmark ([e0dc43b](https://github.com/MirzaAhzam/applock/commit/e0dc43bbbb49ad68be5e852356f5da2510fd79f3))


### Bug Fixes

* **ci:** use full 40-char SHA for release-please-action ([#3](https://github.com/MirzaAhzam/applock/issues/3)) ([39360dc](https://github.com/MirzaAhzam/applock/commit/39360dc1ad90e667746981bb97be7521ba64a9a7))
* **security:** harden config integrity, ACL verification, and tamper recovery ([#13](https://github.com/MirzaAhzam/applock/issues/13)) ([3ea9ad6](https://github.com/MirzaAhzam/applock/commit/3ea9ad6ee6aa0aa6825aea23e2258b0d27972005))
* **service:** fix clippy similar_names and collapsible_if ([acf10d4](https://github.com/MirzaAhzam/applock/commit/acf10d45456eb407259dfd816fa7e2a65545aee5))
* **sys:** fix clippy pedantic lints in M0 spike ([ac8f7ba](https://github.com/MirzaAhzam/applock/commit/ac8f7ba0506f8d7d94356295bff7e0a6cad9b9a8))
* **sys:** fix windows-sys 0.61 features and ETW handle types ([afc9859](https://github.com/MirzaAhzam/applock/commit/afc9859562d820dd3628f05a70456d2a56e6415d))
* **sys:** pass CallbackContext address as Send usize to ETW thread ([597d8d9](https://github.com/MirzaAhzam/applock/commit/597d8d923242e381229571422f9291c57898e33e))
* **sys:** pass null EnableParameters to EnableTraceEx2 and fail CI on bench error ([4d51d98](https://github.com/MirzaAhzam/applock/commit/4d51d98206a52e5129f64e489ba2a3af4f4f8c95))
* **sys:** use try_from for Win32 style constants ([d67e6b9](https://github.com/MirzaAhzam/applock/commit/d67e6b97a8bfd00fa497c4e502faa5b884730608))
