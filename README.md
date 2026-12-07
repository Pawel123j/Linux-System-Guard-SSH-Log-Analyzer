# System Guard — SSH Log Analyzer

Lokalna aplikacja do analizy logów SSH. Rozpoznaje udane i nieudane logowania, nieistniejące konta, adresy IP wysokiego ryzyka oraz przerwane połączenia.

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
- Do pokazów używaj wyłącznie `fixtures/ssh-auth.log` lub danych demo z panelu. Zawierają tylko fikcyjne konta i adresy dokumentacyjne (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; RFC 3849: 2001:db8::/32), czego pilnuje `tests/demo-data.test.mjs`. Na pokazie nie wpisuj webhooka Slack ani prawdziwego adresu e-mail. Po pokazie wyczyść dane strony w przeglądarce.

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
pnpm test   # node:test: CORS, DNS rebinding, odczyt sshd, pusty log vs utrata źródła
pnpm test:coverage   # te same testy + raport pokrycia
pnpm lint
pnpm build
```

Zakres raportu `pnpm test:coverage`: mierzony jest kod z `lib/` (parser, interpretacja odpowiedzi monitora) i `scripts/ssh-monitor.mjs`. Monitor jest liczony, choć testy uruchamiają go w osobnym procesie, bo zamykają go sygnałem SIGINT i V8 zdąży zapisać pokrycie. Pliki testów nie wchodzą do sumy. `app/page.tsx` (widok React) **nie jest mierzony**: node:test go nie wczytuje, więc nie pojawia się w raporcie nawet jako 0%. Widok sprawdzaliśmy ręcznie w przeglądarce. Wynik „all files” dotyczy więc tylko `lib/` i monitora.
