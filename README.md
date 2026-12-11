# keycloak-cns-authenticator

Authenticator Keycloak per la **Carta Nazionale dei Servizi** (CNS / TS-CNS).
Compatibile con **Keycloak 26.8.x** (Quarkus). Fork riscritto di
[lscorcia/keycloak-cns-authenticator](https://github.com/lscorcia/keycloak-cns-authenticator),
fermo a Keycloak 16.

## Cosa fa

1. Legge il certificato client tramite lo SPI `x509cert-lookup` di Keycloak
   (tipicamente `nginx`, che termina il TLS e verifica la catena contro la TSL AgID).
2. Valida il certificato con i controlli standard di Keycloak: scadenza, e se configurati
   CRL / CRL Distribution Point / OCSP, key usage e policy.
3. Estrae il **codice fiscale**, nell'ordine da:
   - `serialNumber` del Subject (`TINIT-<CF>` o `IT:<CF>`)
   - CN nel formato CNS `<CF>/<id carta>.<hash>`
   - un codice fiscale valido qualsiasi presente nel CN
4. Cerca l'utente con username `TINIT-<CF>`, lo stesso che producono i provider SPID e CIE
   (mapper `${ATTRIBUTE.fiscalNumber}`). Quindi lo stesso cittadino resta **un solo utente**
   qualunque metodo usi. Se non lo trova, cerca per attributo `fiscalNumber`.
5. Se l'utente non esiste lo crea con nome e cognome (GIVENNAME / SURNAME), email se presente e `fiscalNumber`.

Non ha dipendenze a runtime: usa solo le API del JDK e di Keycloak.

## Build

```bash
mvn clean package                              # target/cns-authenticator.jar
mvn clean package -Dkeycloak.version=26.8.2    # per un'altra versione di Keycloak
```

## Configurazione Keycloak

Opzioni già impostate nel `Dockerfile` dell'immagine:

```bash
# build-time
KC_SPI_X509CERT_LOOKUP__PROVIDER=nginx
# runtime
KC_SPI_X509CERT_LOOKUP__NGINX__SSL_CLIENT_CERT=SSL_CLIENT_CERT
KC_SPI_X509CERT_LOOKUP__NGINX__TRUST_PROXY_VERIFICATION=true
```

Con `trust-proxy-verification=true` Keycloak si fida della verifica di nginx, ma **solo se**
riceve anche l'header `ssl-client-verify: SUCCESS`. Altrimenti scarta il certificato
in silenzio: nel log compare `nginx could not verify the certificate`.

## Configurazione nginx

```nginx
server {
    listen 443 ssl;
    server_name sso.example.it;

    ssl_certificate     /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;

    # Bundle delle CA dalla TSL AgID (vedi ../update-cns-from-tsl.sh)
    ssl_client_certificate /etc/nginx/ssl/cns-ca-bundle.pem;
    ssl_verify_client      optional;   # chi non ha la carta entra comunque
    ssl_verify_depth       3;
    # NON usare ssl_crl con il bundle della TSL (vedi lo script)

    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;

        proxy_set_header SSL_CLIENT_CERT   $ssl_client_escaped_cert;
        proxy_set_header ssl-client-verify $ssl_client_verify;
    }
}
```

> Con `ssl_verify_client optional` il browser può chiedere un certificato a **ogni** visitatore
> di quel virtual host che ne abbia uno installato. Se dà fastidio, usa un virtual host dedicato
> alla CNS.

## Flow di autenticazione

1. Authentication → duplica il flow `browser`, poi aggiungi l'execution **CNS X.509 (Carta Nazionale dei Servizi)**
   come `Alternative`, **prima** del sotto-flow dei form.
2. Configurazione dell'execution (opzionale, i default vanno bene):

| Opzione | Default | Note |
|---|---|---|
| CNS: prefisso username | `TINIT-` | allineato a SPID/CIE |
| CNS: attributo codice fiscale | `fiscalNumber` | deve essere dichiarato nello User Profile |
| CNS: crea utente se non esiste | `true` | |
| CNS: completa nome/cognome mancanti | `true` | |
| Bypass identity confirmation | `false` | `true` = login diretto senza pagina di conferma |
| CRL Distribution Point / OCSP | off | per controllare la revoca della carta |

Senza configurazione si controlla solo la validità temporale del certificato.

Per la revoca, il controllo CRL/OCSP di Keycloak deve verificare la firma con il certificato
della CA emittente. Quindi va abilitato insieme a un truststore Keycloak che contenga le CA CNS
(`KC_TRUSTSTORE_PATHS=/opt/keycloak/conf/cns-ca-bundle.pem`).

## Test

`mvn test` esegue i test del parser su certificati generati: CN classico CNS, serialNumber ETSI,
`IT:`, omocodia. Il flusso completo è stato verificato su Keycloak 26.8.2 simulando nginx con gli header.
