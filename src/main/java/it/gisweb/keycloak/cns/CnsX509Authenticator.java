package it.gisweb.keycloak.cns;

import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator;
import org.keycloak.authentication.authenticators.x509.CertificateValidator;
import org.keycloak.authentication.authenticators.x509.X509AuthenticatorConfigModel;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;

import it.gisweb.keycloak.cns.CnsCertificateParser.CnsIdentity;

/**
 * Autenticazione con Carta Nazionale dei Servizi (CNS / TS-CNS).
 *
 * <p>Il certificato client arriva dal {@code X509ClientCertificateLookup} configurato
 * (tipicamente {@code nginx}, che termina il TLS e verifica la catena contro la TSL AgID).
 * L'utente è individuato dal codice fiscale: username {@code <prefisso><CF>}
 * (default {@code TINIT-<CF>}, identico a quello generato dai provider SPID/CIE), oppure
 * attributo {@code fiscalNumber}. Se non esiste viene creato.
 */
public class CnsX509Authenticator extends AbstractX509ClientCertificateAuthenticator {

    private static final Logger logger = Logger.getLogger(CnsX509Authenticator.class);

    public static final String USERNAME_PREFIX = "cns.username-prefix";
    public static final String FISCAL_NUMBER_ATTRIBUTE = "cns.fiscal-number-attribute";
    public static final String CREATE_USER = "cns.create-user";
    public static final String UPDATE_NAMES = "cns.update-names";

    public static final String DEFAULT_USERNAME_PREFIX = "TINIT-";
    public static final String DEFAULT_FISCAL_NUMBER_ATTRIBUTE = "fiscalNumber";

    public CnsX509Authenticator(boolean legacyCriticalBehavior) {
        super(legacyCriticalBehavior);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        try {
            X509Certificate[] certs = getCertificateChain(context);
            if (certs == null || certs.length == 0) {
                logger.debug("[CNS] nessun certificato client: si prosegue con il flow");
                context.attempted();
                return;
            }
            X509Certificate cert = certs[0];
            String subjectDN = cert.getSubjectX500Principal().getName();

            saveX509CertificateAuditDataToAuthSession(context, cert);
            recordX509CertificateAuditDataViaContextEvent(context);

            X509AuthenticatorConfigModel config = effectiveConfig(context.getAuthenticatorConfig());

            try {
                CertificateValidator validator = certificateValidationParameters(context.getSession(), config).build(certs);
                validator.validateTrust()
                         .validateCASubjectDN()
                         .validateTimestamps()
                         .validateKeyUsage(isLegacyCriticalBehavior())
                         .validateExtendedKeyUsage(isLegacyCriticalBehavior())
                         .validatePolicy()
                         .checkRevocationStatus();
            } catch (Exception e) {
                logger.warnf("[CNS] certificato non valido (%s): %s", subjectDN, e.getMessage());
                context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
                fail(context, subjectDN, "Certificato CNS non valido, scaduto o revocato.");
                return;
            }

            Optional<CnsIdentity> parsed = CnsCertificateParser.parse(cert);
            if (parsed.isEmpty()) {
                logger.warnf("[CNS] codice fiscale non trovato nel certificato: %s", subjectDN);
                context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
                fail(context, subjectDN, "Il certificato non contiene un codice fiscale: non sembra una CNS.");
                return;
            }
            CnsIdentity id = parsed.get();
            Map<String, String> cfg = config.getConfig();
            String prefix = cfg.getOrDefault(USERNAME_PREFIX, DEFAULT_USERNAME_PREFIX);
            String attribute = cfg.getOrDefault(FISCAL_NUMBER_ATTRIBUTE, DEFAULT_FISCAL_NUMBER_ATTRIBUTE);
            String username = (prefix == null ? "" : prefix) + id.fiscalCode();

            context.getEvent().detail(Details.USERNAME, username);
            context.getAuthenticationSession().setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, username);

            UserModel user;
            try {
                user = findUser(context.getSession(), context.getRealm(), username, attribute, id.fiscalCode());
            } catch (ModelDuplicateException e) {
                logger.warnf("[CNS] più utenti con codice fiscale %s", id.fiscalCode());
                fail(context, subjectDN, "Esistono più utenti con lo stesso codice fiscale.");
                return;
            }

            if (user == null) {
                if (!Boolean.parseBoolean(cfg.getOrDefault(CREATE_USER, "true"))) {
                    context.getEvent().error(Errors.USER_NOT_FOUND);
                    fail(context, subjectDN, "Utente non registrato.");
                    return;
                }
                user = createUser(context.getSession(), context.getRealm(), username, attribute, id);
            } else if (Boolean.parseBoolean(cfg.getOrDefault(UPDATE_NAMES, "true"))) {
                updateUser(user, attribute, username, id);
            }

            String bruteForceError = AuthenticatorUtils.getDisabledByBruteForceEventError(context, user);
            if (bruteForceError != null) {
                context.getEvent().user(user);
                context.getEvent().error(bruteForceError);
                fail(context, subjectDN, "Utente temporaneamente bloccato.");
                return;
            }
            if (!user.isEnabled()) {
                context.getEvent().user(user);
                context.getEvent().error(Errors.USER_DISABLED);
                fail(context, subjectDN, "Utente disabilitato.");
                return;
            }

            context.setUser(user);
            if (config.getConfirmationPageDisallowed()) {
                context.success(UserCredentialModel.CLIENT_CERT);
            } else {
                context.forceChallenge(confirmPage(context, subjectDN, true, null));
            }
        } catch (Exception e) {
            logger.errorf(e, "[CNS] errore inatteso: %s", e.getMessage());
            context.attempted();
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        if (formData.containsKey("cancel")) {
            context.clearUser();
            context.attempted();
            return;
        }
        if (context.getUser() != null) {
            recordX509CertificateAuditDataViaContextEvent(context);
            context.success(UserCredentialModel.CLIENT_CERT);
            return;
        }
        context.attempted();
    }

    /**
     * Configurazione di default se l'execution non è stata configurata:
     * verifica solo le date di validità (la catena è verificata dal proxy).
     */
    static X509AuthenticatorConfigModel effectiveConfig(AuthenticatorConfigModel model) {
        Map<String, String> values = new HashMap<>();
        values.put(TIMESTAMP_VALIDATION, "true");
        if (model != null && model.getConfig() != null) {
            values.putAll(model.getConfig());
        }
        AuthenticatorConfigModel copy = new AuthenticatorConfigModel();
        if (model != null) {
            copy.setId(model.getId());
            copy.setAlias(model.getAlias());
        }
        copy.setConfig(values);
        return new X509AuthenticatorConfigModel(copy);
    }

    static UserModel findUser(KeycloakSession session, RealmModel realm, String username,
                              String attribute, String fiscalCode) {
        UserModel user = session.users().getUserByUsername(realm, username);
        if (user != null || attribute == null || attribute.isBlank()) {
            return user;
        }
        // utenti creati in altro modo: attributo con o senza prefisso
        for (String value : List.of(username, fiscalCode)) {
            List<UserModel> found = session.users()
                    .searchForUserByUserAttributeStream(realm, attribute, value)
                    .limit(2).toList();
            if (found.size() > 1) {
                throw new ModelDuplicateException("Più utenti con " + attribute + "=" + value);
            }
            if (found.size() == 1) {
                return found.get(0);
            }
        }
        return null;
    }

    static UserModel createUser(KeycloakSession session, RealmModel realm, String username,
                                String attribute, CnsIdentity id) {
        logger.infof("[CNS] creazione utente %s (%s %s)", username, id.firstName(), id.lastName());
        UserModel user = session.users().addUser(realm, username);
        user.setEnabled(true);
        if (id.firstName() != null) user.setFirstName(id.firstName());
        if (id.lastName() != null) user.setLastName(id.lastName());
        if (id.email() != null && session.users().getUserByEmail(realm, id.email()) == null) {
            user.setEmail(id.email());
        }
        if (attribute != null && !attribute.isBlank()) {
            user.setSingleAttribute(attribute, username);
        }
        return user;
    }

    static void updateUser(UserModel user, String attribute, String username, CnsIdentity id) {
        if (isBlank(user.getFirstName()) && id.firstName() != null) user.setFirstName(id.firstName());
        if (isBlank(user.getLastName()) && id.lastName() != null) user.setLastName(id.lastName());
        if (attribute != null && !attribute.isBlank() && isBlank(user.getFirstAttribute(attribute))) {
            user.setSingleAttribute(attribute, username);
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    /** Mostra l'errore ma lascia proseguire il flow (es. verso SPID/CIE o username/password). */
    private void fail(AuthenticationFlowContext context, String subjectDN, String message) {
        context.challenge(confirmPage(context, subjectDN, false, message));
        context.attempted();
    }

    private Response confirmPage(AuthenticationFlowContext context, String subjectDN,
                                 boolean ok, String errorMessage) {
        LoginFormsProvider form = context.form();
        if (errorMessage != null) {
            List<FormMessage> errors = new LinkedList<>();
            errors.add(new FormMessage(errorMessage));
            form.setErrors(errors);
        }
        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add("username", context.getUser() != null ? context.getUser().getUsername() : "");
        formData.add("subjectDN", subjectDN);
        formData.add("isUserEnabled", String.valueOf(ok));
        form.setFormData(formData);
        return form.createX509ConfirmPage();
    }
}
