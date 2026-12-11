package it.gisweb.keycloak.cns;

import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

/**
 * Estrae i dati anagrafici da un certificato di autenticazione CNS / TS-CNS.
 *
 * <p>Il codice fiscale viene cercato, in ordine, in:
 * <ol>
 *   <li>attributo {@code serialNumber} (2.5.4.5) del Subject, nei formati
 *       {@code TINIT-<CF>} (ETSI EN 319 412-1) o {@code IT:<CF>};</li>
 *   <li>Common Name nel formato CNS {@code <CF>/<id carta>.<hash>};</li>
 *   <li>un qualunque codice fiscale valido contenuto nel CN.</li>
 * </ol>
 * Non usa BouncyCastle: solo API JDK.
 */
public final class CnsCertificateParser {

    static final String OID_SURNAME = "2.5.4.4";
    static final String OID_SERIALNUMBER = "2.5.4.5";
    static final String OID_GIVENNAME = "2.5.4.42";
    static final String OID_DN_QUALIFIER = "2.5.4.46";
    static final String OID_EMAIL = "1.2.840.113549.1.9.1";

    /** Nomi "parlanti" da usare per gli OID che RFC 2253 non conosce. */
    private static final Map<String, String> OID_MAP = Map.of(
            OID_SURNAME, "SURNAME",
            OID_SERIALNUMBER, "SERIALNUMBER",
            OID_GIVENNAME, "GIVENNAME",
            OID_DN_QUALIFIER, "DNQUALIFIER",
            OID_EMAIL, "EMAILADDRESS");

    /** Codice fiscale persona fisica, incluse le sostituzioni per omocodia. */
    static final String CF_REGEX =
            "[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]";
    private static final Pattern CF = Pattern.compile("^" + CF_REGEX + "$");
    private static final Pattern CF_IN_SERIAL = Pattern.compile("^(?:TINIT-|IT:)?(" + CF_REGEX + ")$");
    private static final Pattern CF_IN_CNS_CN = Pattern.compile("^(" + CF_REGEX + ")/");
    private static final Pattern CF_ANYWHERE = Pattern.compile("(?<![A-Z0-9])(" + CF_REGEX + ")(?![A-Z0-9])");

    private CnsCertificateParser() {
    }

    /** Dati estratti dal certificato. */
    public record CnsIdentity(String fiscalCode, String firstName, String lastName, String email, String commonName) {
    }

    public static Optional<CnsIdentity> parse(X509Certificate cert) {
        if (cert == null) {
            return Optional.empty();
        }
        LdapName subject;
        try {
            subject = new LdapName(cert.getSubjectX500Principal().getName(X500Principal.RFC2253, OID_MAP));
        } catch (InvalidNameException e) {
            return Optional.empty();
        }

        String cn = firstValue(subject, "CN");
        String serial = firstValue(subject, "SERIALNUMBER");
        String fiscalCode = extractFiscalCode(serial, cn);
        if (fiscalCode == null) {
            return Optional.empty();
        }

        String email = firstValue(subject, "EMAILADDRESS");
        if (email == null) {
            email = rfc822SubjectAltName(cert);
        }
        return Optional.of(new CnsIdentity(
                fiscalCode,
                capitalize(firstValue(subject, "GIVENNAME")),
                capitalize(firstValue(subject, "SURNAME")),
                email != null ? email.trim().toLowerCase(Locale.ROOT) : null,
                cn));
    }

    static String extractFiscalCode(String serialNumber, String commonName) {
        if (serialNumber != null) {
            Matcher m = CF_IN_SERIAL.matcher(normalize(serialNumber));
            if (m.matches()) {
                return m.group(1);
            }
        }
        if (commonName != null) {
            String cn = normalize(commonName);
            Matcher m = CF_IN_CNS_CN.matcher(cn);
            if (m.find()) {
                return m.group(1);
            }
            m = CF_ANYWHERE.matcher(cn);
            if (m.find()) {
                return m.group(1);
            }
        }
        return null;
    }

    public static boolean isValidFiscalCode(String cf) {
        return cf != null && CF.matcher(cf).matches();
    }

    private static String normalize(String s) {
        return s.trim().toUpperCase(Locale.ROOT);
    }

    private static String firstValue(LdapName name, String type) {
        // LdapName elenca gli RDN dal meno al più specifico: l'ordine non conta, ne cerchiamo uno.
        for (Rdn rdn : name.getRdns()) {
            if (type.equalsIgnoreCase(rdn.getType())) {
                Object v = rdn.getValue();
                if (v instanceof String s && !s.isBlank()) {
                    return s.trim();
                }
            }
        }
        return null;
    }

    private static String rfc822SubjectAltName(X509Certificate cert) {
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans == null) {
                return null;
            }
            for (List<?> san : sans) {
                if (san.size() >= 2 && Integer.valueOf(1).equals(san.get(0)) && san.get(1) instanceof String s) {
                    return s;
                }
            }
        } catch (CertificateParsingException ignored) {
            // nessun SAN leggibile
        }
        return null;
    }

    /** "ROSSI DE MARCO" -> "Rossi De Marco", "D'ANGELO" -> "D'Angelo". */
    static String capitalize(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        String lower = s.trim().toLowerCase(Locale.ITALIAN);
        StringBuilder out = new StringBuilder(lower.length());
        boolean upNext = true;
        for (char c : lower.toCharArray()) {
            out.append(upNext ? Character.toUpperCase(c) : c);
            upNext = c == ' ' || c == '\'' || c == '-';
        }
        return out.toString();
    }
}
