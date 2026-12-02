/**
 * A mock SAML identity provider for the live tests. It runs in the test
 * process: in SP-initiated SAML the browser carries the AuthnRequest to the
 * IdP and the signed response back to the ACS, so the deployment never has to
 * reach it. The signing key is generated per run with openssl and never stored.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import * as saml from "samlify";

// The IdP side never validates XML it receives; it only builds responses.
saml.setSchemaValidator({ validate: async () => "skipped" });

const EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
export const IDP_ENTITY = "https://idp.saml.test/metadata";
export const IDP_SSO = "https://idp.saml.test/sso";

function openssl() {
  const git = "C:\\Program Files\\Git\\usr\\bin\\openssl.exe";
  return process.platform === "win32" && existsSync(git) ? git : "openssl";
}

function keyPair() {
  const dir = mkdtempSync(join(tmpdir(), "ironlatch-saml-"));
  try {
    execFileSync(
      openssl(),
      ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ironlatch test idp",
        "-keyout", join(dir, "idp.key"), "-out", join(dir, "idp.crt")],
      { stdio: "ignore" },
    );
    return { key: readFileSync(join(dir, "idp.key"), "utf8"), cert: readFileSync(join(dir, "idp.crt"), "utf8") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const TEMPLATE =
  '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{ID}" Version="2.0" IssueInstant="{IssueInstant}" Destination="{Destination}" InResponseTo="{InResponseTo}"><saml:Issuer>{Issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{StatusCode}"/></samlp:Status><saml:Assertion ID="{AssertionID}" Version="2.0" IssueInstant="{IssueInstant}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>{Issuer}</saml:Issuer><saml:Subject><saml:NameID Format="{NameIDFormat}">{NameID}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{SubjectConfirmationDataNotOnOrAfter}" Recipient="{SubjectRecipient}" InResponseTo="{InResponseTo}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{ConditionsNotBefore}" NotOnOrAfter="{ConditionsNotOnOrAfter}"><saml:AudienceRestriction><saml:Audience>{Audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>{AttributeStatement}</saml:Assertion></samlp:Response>';

const attribute = (name: string) => ({
  name,
  valueTag: name,
  nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
  valueXsiType: "xs:string",
});

export function createMockIdp(signingKey = keyPair()) {
  const idp = saml.IdentityProvider({
    entityID: IDP_ENTITY,
    privateKey: signingKey.key,
    signingCert: signingKey.cert,
    isAssertionEncrypted: false,
    wantAuthnRequestsSigned: false,
    nameIDFormat: [EMAIL_FORMAT],
    singleSignOnService: [{ Binding: saml.Constants.namespace.binding.redirect, Location: IDP_SSO }],
    loginResponseTemplate: {
      context: TEMPLATE,
      attributes: [attribute("email"), attribute("givenName"), attribute("surname")],
    },
  });

  /**
   * Answers the redirect the SP sent the browser to, as the IdP would after the
   * user signs in. `tamper` changes the signed XML to prove signatures are checked.
   */
  async function respond(
    redirectUrl: string,
    spMetadata: string,
    user: { email: string; givenName: string; surname: string },
    opts: { tamper?: (xml: string) => string; inResponseTo?: string } = {},
  ) {
    const url = new URL(redirectUrl);
    const request = inflateRawSync(Buffer.from(url.searchParams.get("SAMLRequest")!, "base64")).toString();
    const requestId = opts.inResponseTo ?? /\bID="([^"]+)"/.exec(request)![1]!;
    const sp = saml.ServiceProvider({ metadata: spMetadata });
    const acs = sp.entityMeta.getAssertionConsumerService(saml.Constants.wording.binding.post) as string;
    const now = new Date();
    const later = new Date(now.getTime() + 5 * 60 * 1000);
    const { context } = (await idp.createLoginResponse(
      sp,
      { extract: { request: { id: requestId } } },
      saml.Constants.wording.binding.post,
      user,
      (template: string) => {
        const id = `_${crypto.randomUUID()}`;
        return {
          id,
          context: saml.SamlLib.replaceTagsByValue(template, {
            ID: id,
            AssertionID: `_${crypto.randomUUID()}`,
            Destination: acs,
            Audience: sp.entityMeta.getEntityID(),
            SubjectRecipient: acs,
            Issuer: IDP_ENTITY,
            IssueInstant: now.toISOString(),
            StatusCode: "urn:oasis:names:tc:SAML:2.0:status:Success",
            ConditionsNotBefore: now.toISOString(),
            ConditionsNotOnOrAfter: later.toISOString(),
            SubjectConfirmationDataNotOnOrAfter: later.toISOString(),
            NameIDFormat: EMAIL_FORMAT,
            NameID: user.email,
            InResponseTo: requestId,
            attrEmail: user.email,
            attrGivenName: user.givenName,
            attrSurname: user.surname,
          }),
        };
      },
    )) as { context: string };
    let samlResponse = context;
    if (opts.tamper) {
      samlResponse = Buffer.from(opts.tamper(Buffer.from(context, "base64").toString())).toString("base64");
    }
    return { acs, form: { SAMLResponse: samlResponse, RelayState: url.searchParams.get("RelayState") ?? "" } };
  }

  return { metadata: idp.getMetadata(), cert: signingKey.cert, respond };
}
