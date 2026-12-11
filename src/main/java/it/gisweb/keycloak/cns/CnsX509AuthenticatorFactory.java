package it.gisweb.keycloak.cns;

import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.CANONICAL_DN;
import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.CUSTOM_ATTRIBUTE_NAME;
import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.MAPPING_SOURCE_SELECTION;
import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.REGULAR_EXPRESSION;
import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.SERIALNUMBER_HEX;
import static org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticator.USER_MAPPER_SELECTION;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.x509.AbstractX509ClientCertificateAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

public class CnsX509AuthenticatorFactory extends AbstractX509ClientCertificateAuthenticatorFactory {

    /** Stesso id della versione precedente: i flow già configurati restano validi. */
    public static final String PROVIDER_ID = "cns-auth-x509-client-username-form";

    /** Opzioni X.509 standard che qui non servono (l'identità è sempre il codice fiscale). */
    private static final Set<String> IGNORED_X509_OPTIONS = Set.of(
            MAPPING_SOURCE_SELECTION, REGULAR_EXPRESSION, USER_MAPPER_SELECTION,
            CUSTOM_ATTRIBUTE_NAME, CANONICAL_DN, SERIALNUMBER_HEX);

    private static final List<ProviderConfigProperty> CNS_CONFIG;

    static {
        List<ProviderConfigProperty> props = new ArrayList<>(ProviderConfigurationBuilder.create()
                .property()
                    .name(CnsX509Authenticator.USERNAME_PREFIX)
                    .label("CNS: prefisso username")
                    .helpText("Lo username è <prefisso><CODICE FISCALE>. Con 'TINIT-' coincide con quello creato dai provider SPID e CIE, quindi lo stesso cittadino resta un solo utente.")
                    .type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(CnsX509Authenticator.DEFAULT_USERNAME_PREFIX)
                    .add()
                .property()
                    .name(CnsX509Authenticator.FISCAL_NUMBER_ATTRIBUTE)
                    .label("CNS: attributo codice fiscale")
                    .helpText("Attributo utente in cui salvare (e con cui cercare) il codice fiscale. Vuoto = non usato.")
                    .type(ProviderConfigProperty.STRING_TYPE)
                    .defaultValue(CnsX509Authenticator.DEFAULT_FISCAL_NUMBER_ATTRIBUTE)
                    .add()
                .property()
                    .name(CnsX509Authenticator.CREATE_USER)
                    .label("CNS: crea utente se non esiste")
                    .type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true")
                    .add()
                .property()
                    .name(CnsX509Authenticator.UPDATE_NAMES)
                    .label("CNS: completa nome/cognome mancanti")
                    .helpText("Se l'utente esiste ma non ha nome, cognome o codice fiscale, li prende dal certificato.")
                    .type(ProviderConfigProperty.BOOLEAN_TYPE)
                    .defaultValue("true")
                    .add()
                .build());
        configProperties.stream()
                .filter(p -> !IGNORED_X509_OPTIONS.contains(p.getName()))
                .forEach(props::add);
        CNS_CONFIG = List.copyOf(props);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "CNS X.509 (Carta Nazionale dei Servizi)";
    }

    @Override
    public String getHelpText() {
        return "Login con CNS / TS-CNS: individua o crea l'utente dal codice fiscale contenuto nel certificato client.";
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CNS_CONFIG;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new CnsX509Authenticator(isLegacyCriticalBehavior());
    }
}
