# System Guard — SSH Log Analyzer

Lokalna aplikacja do analizy logów SSH. Rozpoznaje udane i nieudane logowania, nieistniejące konta, adresy IP wysokiego ryzyka oraz przerwane połączenia.

## Szybki start (od czystego checkoutu)

Wymagane narzędzia:

| Narzędzie | Wersja | Źródło |
| --- | --- | --- |
| Node.js | ≥ 22.13.0 (CI: 22.13.0) | `engines` w `package.json`, `.github/workflows/ci.yml` |
| pnpm | ≥ 10.26.0 zalecane (CI: 10.18.3) | `allowBuilds` w `pnpm-workspace.yaml` jest rozumiane od 10.26.0; starsze wersje pomijają skrypty instalacyjne `esbuild`, `unrs-resolver` i `workerd` i ostrzegają „Ignored build scripts”. Testy, lint i build przechodzą także wtedy. |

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

Rozpoznawane są wpisy w klasycznym formacie syslog (`Aug 29 09:00:01 host sshd[123]: …`). Wpisy ze znacznikiem czasu RFC 3339 (`2026-08-29T09:00:01.000000+00:00 host sshd[123]: …`) trafiają do „Nierozpoznany wpis” i nie wchodzą do liczników.

Każda linia pliku to jeden wpis. Urwany wiersz innego programu (np. `CRON`) przed poprawnym wpisem sshd nie wpływa na jego rozpoznanie, o ile wpis zaczyna się w nowej linii. Wpis doklejony do urwanego wiersza bez znaku nowej linii nie jest odzyskiwany: parser celowo nie szuka nagłówka sysloga w środku linii, żeby tekst z nazwy konta nie mógł udawać osobnego zdarzenia. Monitor na żywo wstrzymuje niedokończoną ostatnią linię pliku do czasu dopisania znaku nowej linii.

Czas wpisu jest pokazywany tak, jak zapisał go syslog: czas lokalny serwera, bez roku i strefy (`Aug  9 07:05:03` → `Aug 9 07:05:03`). Panel nie przelicza go na strefę przeglądarki, a oś „Aktywność w czasie” grupuje wpisy po godzinie z logu (`07:00`).

Karta „Rozpoznane obce konta” liczy różne nazwy nieistniejących kont, nie wpisy: `Invalid user alfa`, `Failed password for invalid user alfa` i `Invalid user beta` to 3 zdarzenia, ale 2 konta.

## Co zapisuje aplikacja

Historia analiz, lokalna lista blokad oraz progi ryzyka są przechowywane wyłącznie w pamięci przeglądarki danego urządzenia. Pełne logi nie są tam zapisywane.

Adres webhooka Slack jest trzymany wyłącznie w aktywnej sesji przeglądarki. Po wyraźnym zaznaczeniu opcji automatycznej może wysyłać alerty wysokiego ryzyka. Funkcja e-mail tworzy gotową wiadomość w domyślnym kliencie pocztowym; nie wymaga ani nie przechowuje danych SMTP.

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
