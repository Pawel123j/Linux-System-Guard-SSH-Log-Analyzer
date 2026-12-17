# System Guard — SSH Log Analyzer

**Polski** · [English](README.en.md)

Lokalna aplikacja do analizy logów SSH. Rozpoznaje udane i nieudane logowania, nieistniejące konta, przerwane połączenia, przekroczenia limitu prób i ślady skanerów, a dla każdego adresu IP wylicza poziom ryzyka z wyjaśnieniem, które reguły zadziałały. Ocena opiera się na regułach progowych, nie na modelu ML (zob. [Ograniczenia](#ograniczenia)).

## Szybki start (od czystego checkoutu)

Wymagane narzędzia:

| Narzędzie | Wersja | Źródło |
| --- | --- | --- |
| Node.js | ≥ 22.13.0 (CI: 22.13.0) | `engines` w `package.json`, `.github/workflows/ci.yml` |
| pnpm | ≥ 10.26.0 (CI: 10.28.0) | `allowBuilds` w `pnpm-workspace.yaml` jest rozumiane od 10.26.0; starsze wersje pomijają skrypty instalacyjne `esbuild`, `unrs-resolver` i `workerd` i ostrzegają „Ignored build scripts”. |

Nie są potrzebne żadne usługi zewnętrzne, konta, klucze ani płatny runner. Wszystko działa na 127.0.0.1 z danymi syntetycznymi z `fixtures/`.

~~~bash
pnpm install --frozen-lockfile
pnpm test        # oczekiwane: kod wyjścia 0, „# fail 0”
~~~

Pierwszy dowód (pusty log a utrata źródła zdarzeń), bez przeglądarki:

~~~bash
cp fixtures/ssh-auth.log /tmp/guard-auth.log
pnpm monitor -- --file /tmp/guard-auth.log --from-start &
curl -s http://127.0.0.1:8789/events   # 6 linii sshd, "error":null
curl -s http://127.0.0.1:8789/events   # "lines":[], "error":null  → panel: aktywny
mv /tmp/guard-auth.log /tmp/guard-auth.log.old
curl -s http://127.0.0.1:8789/events   # "lines":[], "error":"ENOENT…" → panel: błąd
~~~

## Uruchomienie panelu

~~~bash
pnpm dev
~~~

Następnie otwórz adres wyświetlony w terminalu (domyślnie http://localhost:3000). Możesz zaimportować plik auth.log, secure albo plik tekstowy z wpisami sshd.

Wersja produkcyjna:

~~~bash
pnpm build
pnpm start   # http://127.0.0.1:3000, tylko loopback
~~~

Oba polecenia (`pnpm dev`, `pnpm start`) nasłuchują wyłącznie na adresie lokalnym, tak jak monitor. Jeśli panel ma być dostępny z innych maszyn, wskaż to jawnie: `pnpm start -- --hostname 0.0.0.0`. Panel nie przechowuje logów po stronie serwera, ale bez tej flagi nie jest wystawiany w sieci. Wymagany Node.js ≥ 22.13.0 (`engines` w `package.json`); pnpm przy starszej wersji tylko ostrzega.

Rozpoznawane są wpisy w dwóch formatach nagłówka: klasycznym syslog (`Aug 29 09:00:01 host sshd[123]: …`) oraz ze znacznikiem czasu RFC 3339 ze strefą (`2026-08-29T09:00:01.000000+02:00 host sshd[123]: …`, np. rsyslog `RSYSLOG_FileFormat` albo `journalctl -o short-iso-precise`). Ten sam wpis sshd w obu formatach daje to samo zdarzenie i te same liczniki; plik może mieszać oba formaty. Znacznik RFC 3339 bez strefy, ze spacją zamiast `T` albo z niemożliwą datą (np. `2026-02-29`, godzina `24`) trafia do „Nierozpoznany wpis” i nie wchodzi do liczników. Przykład: `fixtures/ssh-auth-rfc3339.log` (te same zdarzenia co `fixtures/ssh-auth.log`).

Każda linia pliku to jeden wpis. Urwany wiersz innego programu (np. `CRON`) przed poprawnym wpisem sshd nie wpływa na jego rozpoznanie, o ile wpis zaczyna się w nowej linii. Wpis doklejony do urwanego wiersza bez znaku nowej linii nie jest odzyskiwany: parser celowo nie szuka nagłówka sysloga w środku linii, żeby tekst z nazwy konta nie mógł udawać osobnego zdarzenia. Monitor na żywo wstrzymuje niedokończoną ostatnią linię pliku do czasu dopisania znaku nowej linii.

Czas wpisu jest pokazywany tak, jak zapisał go log, i nie jest przeliczany na strefę przeglądarki. Dla syslog to czas lokalny serwera, bez roku i strefy (`Aug  9 07:05:03` → `Aug 9 07:05:03`). Dla RFC 3339 to data i godzina zapisane w logu razem ze strefą, bez ułamka sekundy (`2026-08-29T07:05:03.000000+02:00` → `2026-08-29 07:05:03 +02:00`, `Z` → `UTC`); ten sam moment w UTC (`2026-08-29T05:05:03.000Z`) widać w podpowiedzi po najechaniu na czas. Oś „Aktywność w czasie” grupuje wpisy po godzinie z logu (`07:00`) w obu formatach. W pliku z wpisami z różnych stref godziny na osi są godzinami lokalnymi każdego wpisu, nie wspólnym UTC.

Karta „Rozpoznane obce konta” liczy różne nazwy nieistniejących kont, nie wpisy: `Invalid user alfa`, `Failed password for invalid user alfa` i `Invalid user beta` to 3 zdarzenia, ale 2 konta.

## Rozpoznawane komunikaty sshd

Nagłówek procesu może mieć postać `sshd[pid]`, `sshd-session[pid]` (OpenSSH 9.8+) lub `sshd-auth[pid]` (OpenSSH 10). Inne programy, nawet z „sshd” w nazwie (np. `sshd-keygen`), nie są brane pod uwagę.

| Komunikat sshd (skrót) | Typ w panelu | Uwagi |
| --- | --- | --- |
| `Accepted <metoda> for <konto> from <IP> port <n>` | Zalogowano | metoda: `password`, `publickey`, `keyboard-interactive/pam`… |
| `Failed <metoda> for [invalid user] <konto> from <IP> port <n>` | Odrzucono | także `Failed none` |
| `Invalid user <konto> from <IP> port <n>` | Nieznany użytkownik | |
| `Connection closed by …`, `Disconnected from [invalid user\|authenticating user\|user] …`, `Disconnecting … : Too many authentication failures`, `Connection reset by …`, `Received disconnect from …` | Przerwane połączenie | z kontem, jeśli sshd je podał |
| `maximum authentication attempts exceeded for …` | Limit prób (MaxAuthTries) | |
| `Did not receive identification string`, `banner exchange: … invalid format`, `Unable to negotiate with …`, `Bad protocol version identification` | Połączenie bez SSH (skan) | typowy ślad skanerów portów |
| `message repeated N times: [ <komunikat> ]` (rsyslog) | jak komunikat w środku | liczony N razy (kolumna „Liczba” w CSV, „×N” w tabeli); N od 1 do 1 000 000 |

Każde zdarzenie ma pole `rule` z identyfikatorem wzorca, który je rozpoznał.

Wpis trafia do „Nierozpoznany wpis” (i nie wchodzi do liczników ani ocen), gdy:

- komunikat nie pasuje do żadnego wzorca (np. `Server listening on …`);
- adres nie jest dosłownym IPv4/IPv6 (oktet > 255, zero wiodące, niepełny IPv6, nazwa hosta przy `UseDNS yes`);
- port nie jest liczbą 0–65535 albo go brakuje;
- po adresie i porcie jest nieznany tekst.

Nazwa konta pochodzi od klienta SSH i może zawierać spacje, a nawet tekst `from 192.0.2.1 port 1`. sshd zawsze dopisuje prawdziwy adres i port na końcu, dlatego parser bierze adres z końca linii: `Invalid user x from 192.0.2.250 port 1 from 198.51.100.7 port 40001` daje konto `x from 192.0.2.250 port 1` i adres `198.51.100.7`.

Przykład wszystkich wariantów: `fixtures/ssh-auth-variants.log` (27 linii, dane fikcyjne). Oczekiwane wyniki: 4 × nieznany użytkownik, 14 × odrzucono (w tym 5 z jednej linii „message repeated”), 5 × przerwane połączenie, 1 × limit prób, 2 × zalogowano, 3 × skan, 2 × nierozpoznany wpis. Pilnują tego `tests/log-formats.test.mjs` i `tests/risk.test.mjs`.

## Reguły ryzyka i wyjaśnienia

Ryzyko liczone jest osobno dla każdego adresu IP (`lib/risk.ts`). Każdy punkt ma uzasadnienie, które panel pokazuje po kliknięciu adresu („Dlaczego … ryzyko”), a raport HTML/PDF w kolumnie „Uzasadnienie”. Progi `N`, `M` i `R` pochodzą z panelu „Polityka” (domyślnie 10, 5 i 3).

| Reguła (`rule`) | Warunek | Punkty |
| --- | --- | --- |
| `failures_high` | nieudane logowania ≥ N | 5 |
| `failures_medium` | nieudane logowania ≥ M | 3 |
| `failures_low` | nieudane logowania ≥ max(1, M − 2) | 1 |
| `invalid_accounts_many` / `_some` | różne nieistniejące konta ≥ 4 / ≥ 2 | 3 / 2 |
| `root_attempts` | nieudane logowania na `root` ≥ R | 2 |
| `broad_targeting` | nieudane ≥ M i ≥ 3 różne konta | 2 |
| `success_after_failures` | udane logowanie, przed którym z tego adresu było ≥ M porażek | 3 |
| `auth_limit` | sshd przerwał sesję po MaxAuthTries | 1 |
| `probes` | ≥ 3 połączenia bez powitania SSH | 1 |

Poziom: **Wysokie** od 5 pkt, **Średnie** od 2 pkt, poniżej **Niskie**. Uwagi do liczenia:

- Liczą się tylko wiersze `Failed …`. Zamknięcie połączenia i limit prób z tej samej próby nie zwiększają liczby porażek ani prób na root.
- Nieistniejące konta liczone są jako różne nazwy, a nie wiersze (jedna próba to zwykle 2–3 wiersze).
- Adres z listy „zaufane IP” dostaje 0 pkt z uzasadnieniem `trusted_ip`. Porażki na konta z listy „zaufane konta” nie wchodzą do oceny i są pokazane jako `trusted_users_ignored`. Nie dotyczy to wierszy `invalid user` o tej samej nazwie.
- Kolejność ma znaczenie tylko dla `success_after_failures`: udane logowanie przed serią porażek nie uruchamia tej reguły.

## Ograniczenia

- To reguły progowe, a nie wytrenowany model ani detekcja anomalii. „Wysokie ryzyko” znaczy tylko tyle, że spełniono progi. Nie dowodzi ataku, a „Niskie” nie wyklucza go (np. powolny atak rozłożony na wiele adresów albo przejęty klucz bez porażek).
- Ocena dotyczy pojedynczego adresu IP w obrębie wczytanego pliku lub bufora monitora. Nie ma okien czasowych ani korelacji między adresami (NAT, IPv6 z wielu adresów jednej sieci, botnety).
- Komunikaty PAM (`pam_unix(sshd:auth): authentication failure …`) są celowo pomijane, bo dublują `Failed password` i liczyłyby porażki dwa razy. Komunikaty innych usług (fail2ban, journald `_SYSTEMD_*`, audit) i formatu RFC 5424 nie są obsługiwane.
- Przy `UseDNS yes` sshd zapisuje nazwę hosta zamiast IP. Takie wpisy są nierozpoznane, bo nazwy nie da się bezpiecznie zablokować ani porównać.
- Format syslog BSD nie ma roku ani strefy, więc wpisy z przełomu roku lub z różnych stref nie są porządkowane w czasie. Kolejność wierszy w pliku jest traktowana jako kolejność zdarzeń.
- Analiza jest pasywna i lokalna. Aplikacja nie skanuje sieci, nie łączy się z badanymi adresami i nie zmienia zapory. Skrypt fail2ban jest tylko plikiem do ręcznej weryfikacji.

## Co zapisuje aplikacja

Pełne logi nie są zapisywane w przeglądarce. Treść wczytanego pliku żyje tylko w pamięci otwartej karty.

| Element | Źródło danych | Gdzie trafia | Widoczność |
| --- | --- | --- | --- |
| Historia analiz | liczniki z analizy i nazwa pliku | `localStorage` (`system-guard-history-v1`, do 90 wpisów) | ta przeglądarka, bez wygaśnięcia |
| Lista blokad | adresy IP dodane ręcznie | `localStorage` (`system-guard-blocklist-v1`) | jw. |
| Polityka | progi ryzyka, **zaufane IP i nazwy kont** | `localStorage` (`system-guard-policy-v1`) | jw. |
| Ustawienia alertów | zgoda na powiadomienia, **adres e-mail odbiorcy**, opcja Slack | `localStorage` (`system-guard-alerts-v1`) | jw.; adres e-mail zostaje do ręcznego wyczyszczenia |
| Adres monitora i interwał | pole „Adres lokalnego monitora” | `localStorage` (`system-guard-monitor-v1`) | jw. |
| Webhook Slack | pole formularza | tylko stan bieżącej karty (nie trafia do `localStorage`) | znika po zamknięciu karty |
| Eksport CSV | aktualnie widoczne zdarzenia, **w tym surowe wpisy sshd** | plik pobrany przez użytkownika | tam, gdzie użytkownik go zapisze |
| Raport HTML / PDF | podsumowanie, ranking IP z nazwami kont, lista blokad, nazwa pliku | plik / okno druku | jw.; bez surowych wpisów |
| Skrypt Fail2ban | lista blokad | plik `.sh` | jw.; nic nie jest uruchamiane automatycznie |
| Alert Slack | nazwa pliku i adresy IP wysokiego ryzyka | **zewnętrzny webhook** | tylko po wpisaniu webhooka i wyraźnej zgodzie |
| Alert e-mail | liczniki i adresy IP wysokiego ryzyka | `mailto:` w domyślnym kliencie poczty | wysyłkę wykonuje użytkownik; bez danych SMTP |

### Granice zaufania i pokaz

- Monitor czyta tylko wskazany plik (wystarczy prawo odczytu: na Debianie/Ubuntu grupa `adm` dla `/var/log/auth.log`, bez `sudo`). Nasłuchuje na 127.0.0.1 (port > 1024, bez dodatkowych uprawnień) i odrzuca obce `Origin` (403) oraz obcy `Host` (421). Komunikat `error` może zawierać ścieżkę pliku, ale widzą go tylko dozwolone lokalne strony.
- Panel (`pnpm dev` / `pnpm start`) słucha tylko na loopback i nie wysyła logów poza przeglądarkę. Jedyny ruch zewnętrzny to opcjonalny alert Slack.
- Do pokazów używaj wyłącznie plików z `fixtures/` lub danych demo z panelu. Zawierają tylko fikcyjne konta i adresy dokumentacyjne (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; RFC 3849: 2001:db8::/32), czego pilnuje `tests/demo-data.test.mjs`. Na pokazie nie wpisuj webhooka Slack ani prawdziwego adresu e-mail. Po pokazie wyczyść dane strony w przeglądarce.

## Monitor logów na żywo

Dołączony agent nasłuchuje wskazanego pliku i udostępnia nowe linie wyłącznie przez adres 127.0.0.1.

~~~bash
pnpm monitor -- --file /var/log/auth.log
~~~

W panelu wybierz „Uruchom odczyt”. Domyślny adres to http://127.0.0.1:8789/events.

Status monitora w panelu:

| Sytuacja | Odpowiedź `/events` | Status |
| --- | --- | --- |
| Plik czytelny, brak nowych linii (pusty lub cichy log) | 200, `lines: []`, `error: null` | `aktywny` |
| Utrata pliku źródłowego (usunięty, rotacja bez odtworzenia, brak uprawnień) | 200, `lines: []`, `error: "ENOENT…"` | `błąd` |
| Monitor nie odpowiada | brak połączenia lub kod ≠ 2xx | `błąd` |

Limity listy linii (np. przy długiej fiksturze z `--from-start`):

- `/events` zwraca najwyżej 500 linii na odpowiedź, w kolejności z pliku; `pending` to liczba linii czekających na kolejne odpytania (panel odpytuje co ustawiony interwał).
- Monitor buforuje najnowsze 5000 linii sshd. Starsze są odrzucane, a ich liczbę od poprzedniej odpowiedzi podaje pole `dropped` (`/health` pokazuje ją bez zerowania). Panel wyświetla wtedy komunikat „Monitor pominął N najstarszych linii”.
- Przykład: fikstura z 5000 liniami sshd daje 10 odpowiedzi po 500 linii i `dropped: 0`. Przy 5001 liniach pierwsza odpowiedź ma `dropped: 1` i zaczyna się od drugiej linii.

Pusty log nie jest więc mylony z utratą źródła zdarzeń. Po odtworzeniu pliku status wraca do `aktywny` przy kolejnym odpytaniu.

Do lokalnego testu możesz użyć przykładowego pliku:

~~~bash
pnpm monitor -- --file fixtures/ssh-auth.log --from-start
~~~

Monitor odpowiada tylko stronom z lokalnego adresu (`http://localhost:*`, `http://127.0.0.1:*`). Jeśli panel jest hostowany pod innym adresem, dopisz go jawnie:

```bash
pnpm monitor -- --file /var/log/auth.log --allow-origin https://twoj-panel.example
```

Żądania z innych stron dostają 403, a żądania z obcym nagłówkiem `Host` (DNS rebinding) dostają 421. Dzięki temu dowolna otwarta w przeglądarce strona nie odczyta adresów IP i nazw kont z logu.

Agent nie zmienia pliku logu, nie wykonuje poleceń zapory i nie otwiera portu w sieci — nasłuchuje wyłącznie na lokalnym adresie loopback.

## Fail2ban

Dodaj zweryfikowane adresy IP do lokalnej listy blokad, a następnie pobierz skrypt z poleceniami fail2ban-client set sshd banip. Przed uruchomieniem sprawdź wygenerowaną listę i upewnij się, że nazwa jaila sshd pasuje do konfiguracji serwera.

## Testy

```bash
pnpm test   # node:test: formaty sshd, reguły ryzyka, CORS, DNS rebinding, pusty log vs utrata źródła
pnpm test:coverage   # te same testy + raport pokrycia
pnpm lint
pnpm build
```

Zakres raportu `pnpm test:coverage`: mierzony jest kod z `lib/` (parser, reguły ryzyka, interpretacja odpowiedzi monitora) i `scripts/ssh-monitor.mjs`. Monitor jest liczony, choć testy uruchamiają go w osobnym procesie, bo zamykają go sygnałem SIGINT i V8 zdąży zapisać pokrycie. Pliki testów nie wchodzą do sumy. `app/page.tsx` (widok React) **nie jest mierzony**: node:test go nie wczytuje, więc nie pojawia się w raporcie nawet jako 0%. Widok sprawdzaliśmy ręcznie w przeglądarce. Wynik „all files” dotyczy więc tylko `lib/` i monitora.
