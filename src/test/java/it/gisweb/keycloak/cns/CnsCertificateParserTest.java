package it.gisweb.keycloak.cns;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import it.gisweb.keycloak.cns.CnsCertificateParser.CnsIdentity;

class CnsCertificateParserTest {

    private static final String CF = "RSSMRA80A01H501U";
    private static KeyPair keys;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        keys = g.generateKeyPair();
    }

    private static X509Certificate cert(X500Name subject, String sanEmail) throws Exception {
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                new X500Name("CN=Test CA,O=Test,C=IT"), BigInteger.valueOf(now),
                new Date(now - 60_000), new Date(now + 86_400_000L), subject, keys.getPublic());
        if (sanEmail != null) {
            b.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.rfc822Name, sanEmail)));
        }
        return new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate())));
    }

    @Test
    void classicCnsCommonName() throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.C, "IT")
                .addRDN(BCStyle.O, "Regione Test/01234567890")
                .addRDN(BCStyle.SURNAME, "DE ROSSI")
                .addRDN(BCStyle.GIVENNAME, "MARIO")
                .addRDN(BCStyle.CN, CF + "/7420091000049623.fmIFRFJxTtz0rzYPC2WJsvpZvAs=")
                .addRDN(BCStyle.DN_QUALIFIER, "16101375")
                .build();
        CnsIdentity id = CnsCertificateParser.parse(cert(subject, null)).orElseThrow();
        assertEquals(CF, id.fiscalCode());
        assertEquals("Mario", id.firstName());
        assertEquals("De Rossi", id.lastName());
        assertNull(id.email());
    }

    @Test
    void etsiSerialNumberAndSanEmail() throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.C, "IT")
                .addRDN(BCStyle.SERIALNUMBER, "TINIT-" + CF)
                .addRDN(BCStyle.SURNAME, "D'ANGELO")
                .addRDN(BCStyle.GIVENNAME, "ANNA MARIA")
                .addRDN(BCStyle.CN, "ANNA MARIA D'ANGELO")
                .build();
        CnsIdentity id = CnsCertificateParser.parse(cert(subject, "Anna@Example.IT")).orElseThrow();
        assertEquals(CF, id.fiscalCode());
        assertEquals("Anna Maria", id.firstName());
        assertEquals("D'Angelo", id.lastName());
        assertEquals("anna@example.it", id.email());
    }

    @Test
    void legacySerialNumberWithItPrefix() throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.SERIALNUMBER, "IT:" + CF)
                .addRDN(BCStyle.CN, "Mario Rossi")
                .addRDN(BCStyle.E, "mario@example.it")
                .build();
        CnsIdentity id = CnsCertificateParser.parse(cert(subject, null)).orElseThrow();
        assertEquals(CF, id.fiscalCode());
        assertEquals("mario@example.it", id.email());
    }

    @Test
    void omocodiaIsAccepted() {
        assertEquals("RSSMRA80A01H50MU", CnsCertificateParser.extractFiscalCode(null, "rssmra80a01h50mu/123.abc"));
    }

    @Test
    void noFiscalCode() throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, "server.example.it").build();
        assertTrue(CnsCertificateParser.parse(cert(subject, null)).isEmpty());
        assertNull(CnsCertificateParser.extractFiscalCode("12345678901", "ACME SPA"));
    }
}
