# Netwatch

I build Netwatch because I dey always wonder how much data I don use.

E dey help me track network usage for my Mac(macOS only).

<img src="main_window.png" width="500px">

*Main window*

<img src="status_bar_popover.png" width="500px">

*Status bar popover*

## Build

To build am from source, run:

```sh
xcodebuild -project Netwatch.xcodeproj -scheme Netwatch -configuration Debug build
```

## Run

After build finish, open the debug app like this:

```sh
open ~/Library/Developer/Xcode/DerivedData/Netwatch-*/Build/Products/Debug/Netwatch.app
```

## Data

Netwatch dey use sqlite save usage samples:

```text
~/Library/Application Support/Netwatch/usage.sqlite
```

The app dey check network counters every second so the live UI fit update. But e no dey store every single second forever. Instead, i dey save minute-level totals inside SQLite:

```sql
usage_minutes(minute_start, rx_bytes, tx_bytes)
```

Those minute rows dey update small-small in [WAL](https://web.archive.org/web/20260721092154/https://en.wikipedia.org/wiki/Write-ahead_logging) mode, so usage wey don commit go survive restart or crash. This one make am lighter than storing full second-by-second history.

I dey use [nettop](https://www.unix.com/man_page/osx/1/nettop/) every few seconds to guess destinations. If e see direct hostname or reverse-DNS name, confidence dey higher.

If remote IP no resolve, Netwatch go group am under the process wey own the traffic, like browser or app name, and internal hash is used for stable grouping.

```sql
domain_usage_minutes(minute_start, domain, domain_hash, rx_bytes, tx_bytes, confidence)
```

So when you see "Top Destinations", remember say na identified traffic be that. The total downloaded/uploaded cards fit pass am, because some traffic no easy to map to one clean domain.

## To-do
- [x] Track device-level download and upload totals.
- [x] Show live down/up speed for the current network activity.
- [x] Save minute-level usage inside SQLite so data no go just vanish after restart.
- [x] Add status bar popover, so person fit check usage quick-quick without opening full window.
- [x] Add time filter for destinations: last 15 min, last hour, last day, all time, and others.
- [x] Show top destinations wey dey chop bandwidth, with confidence labels.
- [x] Group unresolved traffic under process names like Safari, Chrome when clean domain no show.
- [x] Add browser-domain hints for Chrome and Safari using recent tabs and DNS/IP matching.
- [ ] Package a signed release build, without Xcode.
- [ ] Add a cleaner onboarding screen to explain wetin Netwatch dey track and wetin e no know.
- [ ] Add export for CSV/JSON, so person fit carry usage history go spreadsheet.
- [ ] Add per-app summary, not just per-destination summary.
- [ ] Add alerts for data usage, like "warn me when I don use 5 GB today".
- [ ] Add daily, weekly, and monthly charts for usage over time.
- [ ] Add better exact domain attribution with DNS/SNI or Network Extension approach.
- [ ] Add settings for sample interval, database location, and how long history should stay.
- [ ] Add a reset/archive button for old usage data.
