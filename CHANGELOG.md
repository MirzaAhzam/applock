# Changelog

## [0.8.0](https://github.com/MirzaAhzam/applock/compare/v0.7.0...v0.8.0) (2026-12-09)


### Features

* **installer:** add AppLock icon across binaries, windows, and setup ([#78](https://github.com/MirzaAhzam/applock/issues/78)) ([1d25755](https://github.com/MirzaAhzam/applock/commit/1d25755c76d86c798e852b2c503c990170a7f07c))
* **manager:** add App Icon selector and optimize LockUI cold start ([#79](https://github.com/MirzaAhzam/applock/issues/79)) ([c26de9d](https://github.com/MirzaAhzam/applock/commit/c26de9ddb082e15276b639740131ce664d647126))
* **ui:** restyle Manager and LockUI with cyberpunk claymorphism ([#72](https://github.com/MirzaAhzam/applock/issues/72)) ([dc65786](https://github.com/MirzaAhzam/applock/commit/dc65786de8b974041baaf75f392dccc478da8642))


### Bug Fixes

* **lockui:** eliminate multi-session popup flicker and post-unlock reprompt ([#77](https://github.com/MirzaAhzam/applock/issues/77)) ([3faa6e4](https://github.com/MirzaAhzam/applock/commit/3faa6e464646597b60d6765cd2fbeaa9d265bae3))
* **lockui:** make Hello sequential and follow Windows system theme ([#75](https://github.com/MirzaAhzam/applock/issues/75)) ([2eb4a95](https://github.com/MirzaAhzam/applock/commit/2eb4a95053d5409f7645b2345bae1edd4bd4e07d))
* **service:** harden app unlock resume and add Manager Lock all ([#76](https://github.com/MirzaAhzam/applock/issues/76)) ([d67a0a7](https://github.com/MirzaAhzam/applock/commit/d67a0a763ff4edcb8e79ec04f62fad1c7448869a))

## [0.7.0](https://github.com/MirzaAhzam/applock/compare/v0.6.0...v0.7.0) (2026-12-06)


### Features

* **core:** add Windows Hello challenge-response foundation ([#66](https://github.com/MirzaAhzam/applock/issues/66)) ([848ac54](https://github.com/MirzaAhzam/applock/commit/848ac5486373bfdb76329a6e11fdddfe63e60341))
* **lockui:** add Windows Hello unlock to the lock popup ([#69](https://github.com/MirzaAhzam/applock/issues/69)) ([258c47f](https://github.com/MirzaAhzam/applock/commit/258c47f02563dfdee0ec3a190a82488249b8c912))
* **manager:** add Windows Hello setup and per-item password-only policy ([#70](https://github.com/MirzaAhzam/applock/issues/70)) ([7fd75bb](https://github.com/MirzaAhzam/applock/commit/7fd75bb14bae91460f86be4d6274d46009c50345))


### Bug Fixes

* **core:** harden Windows Hello edge cases and add diagnostics ([849e97e](https://github.com/MirzaAhzam/applock/commit/849e97e06c455920ae757f05ddb7c0a0f352aaee))

## [0.6.0](https://github.com/MirzaAhzam/applock/compare/v0.5.1...v0.6.0) (2026-12-06)


### Features

* **vault:** add auto-relock timer and relock on window close ([#63](https://github.com/MirzaAhzam/applock/issues/63)) ([1a193fc](https://github.com/MirzaAhzam/applock/commit/1a193fcdd31fde9df05adb9bcc3841e465990163))


### Bug Fixes

* **manager:** remove transparent or glitchy window ([#62](https://github.com/MirzaAhzam/applock/issues/62)) ([22fd414](https://github.com/MirzaAhzam/applock/commit/22fd414babc4a0350f65837f0a493ea8a9b5c7f7))
* **manager:** stop transparent or glitchy window ([#64](https://github.com/MirzaAhzam/applock/issues/64)) ([8faa3d6](https://github.com/MirzaAhzam/applock/commit/8faa3d631dd703e5e9edf14e16867b187a3d0d3a))
* **service:** make app locking stable (crash, missing popup, relock) ([#60](https://github.com/MirzaAhzam/applock/issues/60)) ([3f25b6b](https://github.com/MirzaAhzam/applock/commit/3f25b6b25908a1227027d217c56720bd9848c12c))
* **service:** serialize lockout, sample idle CPU, add Store limits ([#65](https://github.com/MirzaAhzam/applock/issues/65)) ([74908c4](https://github.com/MirzaAhzam/applock/commit/74908c419134638574f3366336973af1a627e364))

## [0.5.1](https://github.com/MirzaAhzam/applock/compare/v0.5.0...v0.5.1) (2026-12-03)


### Bug Fixes

* **agent:** fix WhatsApp relock, Explorer, Notepad hang, and Manager UI ([ef96afe](https://github.com/MirzaAhzam/applock/commit/ef96afe7d10d42f522711948d8a3e8a81c761a46))

## [0.5.0](https://github.com/MirzaAhzam/applock/compare/v0.4.3...v0.5.0) (2026-12-02)


### Features

* **vault:** separate visible lock-only folders and dedicated hidden tab ([#54](https://github.com/MirzaAhzam/applock/issues/54)) ([87ee70e](https://github.com/MirzaAhzam/applock/commit/87ee70e780841781f32d1c44938eacb37769cf0f))

## [0.4.3](https://github.com/MirzaAhzam/applock/compare/v0.4.2...v0.4.3) (2026-12-02)


### Bug Fixes

* **vault:** lock and unlock folders reliably without locking out the service ([#52](https://github.com/MirzaAhzam/applock/issues/52)) ([49422ac](https://github.com/MirzaAhzam/applock/commit/49422acf810d4765ecacea12e9e2f9ffc1f60d06))

## [0.4.2](https://github.com/MirzaAhzam/applock/compare/v0.4.1...v0.4.2) (2026-11-30)


### Bug Fixes

* **manager:** force full repaint on UI updates and tab switches ([#47](https://github.com/MirzaAhzam/applock/issues/47)) ([68bc60f](https://github.com/MirzaAhzam/applock/commit/68bc60f5ae3279d4d69322e90a84daffdeaee3a0))
* **vault:** ensure folder unlock always succeeds on valid credential ([#50](https://github.com/MirzaAhzam/applock/issues/50)) ([79a1453](https://github.com/MirzaAhzam/applock/commit/79a1453b6cfb947d0a9ba34574320ffb5f360fec))
* **vault:** reliably intercept Explorer permission dialogs on locked folders ([#49](https://github.com/MirzaAhzam/applock/issues/49)) ([dc5e3a0](https://github.com/MirzaAhzam/applock/commit/dc5e3a0f54e5b61bc96aa1a3c05cdb36405ae809))

## [0.4.1](https://github.com/MirzaAhzam/applock/compare/v0.4.0...v0.4.1) (2026-11-30)


### Bug Fixes

* **vault:** lock Desktop, known folders and all drives reliably ([#45](https://github.com/MirzaAhzam/applock/issues/45)) ([3dbb48d](https://github.com/MirzaAhzam/applock/commit/3dbb48dbc0c4e91cbfe71cf5d86281c80cb6689d))

## [0.4.0](https://github.com/MirzaAhzam/applock/compare/v0.3.3...v0.4.0) (2026-11-30)


### Features

* **agent:** re-lock background tray windows and mask locked notifications ([#39](https://github.com/MirzaAhzam/applock/issues/39)) ([bc16f5e](https://github.com/MirzaAhzam/applock/commit/bc16f5e802c8cb9ea5a8d37a8627e60c393bb80c))
* **lockui:** redesign lock popup with dark navy and orange theme ([#36](https://github.com/MirzaAhzam/applock/issues/36)) ([18e0c3a](https://github.com/MirzaAhzam/applock/commit/18e0c3a6de0f566e2bfe1d6f5e8d611298f460bb))
* **manager:** discover all PC/UWP/system apps, lock UWP packages, and eliminate search lag ([#37](https://github.com/MirzaAhzam/applock/issues/37)) ([c53992f](https://github.com/MirzaAhzam/applock/commit/c53992f935847ecf77828e0cec2f222295611554))
* **vault:** add folder and file quick lock ([#41](https://github.com/MirzaAhzam/applock/issues/41)) ([7e4a760](https://github.com/MirzaAhzam/applock/commit/7e4a7602ac6ca00fe29d0e8737d246d61fac3140))


### Bug Fixes

* **agent:** fix WhatsApp relock, stop message auto-popup, and fix Manager tab glitch ([#40](https://github.com/MirzaAhzam/applock/issues/40)) ([1eb5855](https://github.com/MirzaAhzam/applock/commit/1eb58558bfeffbd3d4b658df1fedfb079d6c7872))
* **lockui:** enforce fixed DPI-scaled dialog size and monitor centering ([#34](https://github.com/MirzaAhzam/applock/issues/34)) ([f27c3e9](https://github.com/MirzaAhzam/applock/commit/f27c3e914a00c24af4860ec2c7aa8e7e598ed5a9))
* **manager:** expand ListView height and clean @{ms-resource} UWP names ([#38](https://github.com/MirzaAhzam/applock/issues/38)) ([2157aca](https://github.com/MirzaAhzam/applock/commit/2157acac0549adbf054c41178ca5b28c603d9189))
* **sys:** allow WRITE_DAC in SDDL_QUICK_LOCK so unlock never fails ([#43](https://github.com/MirzaAhzam/applock/issues/43)) ([ac1feab](https://github.com/MirzaAhzam/applock/commit/ac1feab00c7595d9ebdd4d4c574b3c1564a6ffec))
* **vault,manager:** intercept folder permission dialogs and fix manager UI ([#42](https://github.com/MirzaAhzam/applock/issues/42)) ([94ac3c4](https://github.com/MirzaAhzam/applock/commit/94ac3c4dd672a78d6bfb585b179913623c001816))
* **vault:** verify file and folder unlock with the single credential ([#44](https://github.com/MirzaAhzam/applock/issues/44)) ([b4915a7](https://github.com/MirzaAhzam/applock/commit/b4915a780ef11964d11c68d684e2a0ec3b8d7e54))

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
