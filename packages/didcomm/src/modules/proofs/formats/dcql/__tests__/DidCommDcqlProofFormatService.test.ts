import type { DcqlQueryResult, DocumentLoaderWithContext, JsonObject, JsonValue } from '@credo-ts/core'
import {
  CREDENTIALS_CONTEXT_V1_URL,
  CREDENTIALS_CONTEXT_V2_URL,
  CredoError,
  DcqlService,
  DidResolverService,
  DidsApi,
  defaultDocumentLoader,
  getEd25519VerificationKey2018,
  JsonLdModuleConfig,
  Kms,
  TrustedIssuerContext,
  W3cJsonLdVerifiableCredential,
  W3cV2CredentialService,
} from '@credo-ts/core'
import { getAgentContext } from '../../../../../../../core/tests'
import { DidCommAttachment, DidCommAttachmentData } from '../../../../../decorators/attachment/DidCommAttachment'
import { DidCommProofRole, DidCommProofState } from '../../../models'
import { DidCommRequestPresentationV2Message } from '../../../protocol/v2/messages'
import { DidCommProofExchangeRecord } from '../../../repository'
import {
  DidCommDcqlProofFormatService,
  getLdpVcHolderDid,
  withUnsupportedFormatsUnmatched,
} from '../DidCommDcqlProofFormatService'

const agentContext = getAgentContext()
const dcqlFormatService = new DidCommDcqlProofFormatService()

const pidQuery = { id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['https://example.com/pid'] } }
const mdlQuery = { id: 'mdl', format: 'mso_mdoc', meta: { doctype_value: 'org.iso.18013.5.1.mDL' } }

const matched = (id: string) => ({
  success: true,
  credential_query_id: id,
  valid_credentials: [{ record: { firstCredential: { holder: {} } } }],
})

const queryResult = (credentialSets?: Array<{ options: string[][]; required: boolean }>): DcqlQueryResult =>
  ({
    credentials: [mdlQuery, pidQuery],
    credential_matches: { mdl: matched('mdl'), pid: matched('pid') },
    credential_sets: credentialSets?.map((set) => ({ ...set, matching_options: set.options })),
    can_be_satisfied: true,
  }) as unknown as DcqlQueryResult

const attachment = (json: unknown) =>
  new DidCommAttachment({
    id: 'dcql',
    mimeType: 'application/json',
    data: new DidCommAttachmentData({ json: json as JsonValue }),
  })

const proofRecord = () =>
  new DidCommProofExchangeRecord({
    state: DidCommProofState.RequestReceived,
    threadId: 'thread',
    protocolVersion: 'v2',
    role: DidCommProofRole.Prover,
  })

const request = (overrides: Record<string, unknown> = {}) => ({
  dcql_query: { credentials: [pidQuery] },
  nonce: 'abc-_.~123',
  audience: 'didcomm:did:example:verifier',
  ...overrides,
})

const processRequest = (json: unknown) =>
  dcqlFormatService.processRequest(agentContext, {
    attachment: attachment(json),
    proofRecord: proofRecord(),
    requestMessage: new DidCommRequestPresentationV2Message({ formats: [], requestAttachments: [] }),
  })

describe('DidCommDcqlProofFormatService', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  test('logs once that the format is experimental', async () => {
    const service = new DidCommDcqlProofFormatService()
    const warnSpy = vi.spyOn(agentContext.config.logger, 'warn')
    const processProposal = () =>
      service.processProposal(agentContext, {
        attachment: attachment({ dcql_query: { credentials: [pidQuery] } }),
        proofRecord: proofRecord(),
      })

    await processProposal()
    await processProposal()

    expect(warnSpy).toHaveBeenCalledTimes(1)
    expect(warnSpy).toHaveBeenCalledWith(
      "The DCQL proof format of '@credo-ts/didcomm' is experimental and could have unexpected breaking changes. When using this format, make sure to use strict versions for all @credo-ts packages."
    )
  })

  describe('withUnsupportedFormatsUnmatched', () => {
    test('keeps the supported alternative option of a credential set', () => {
      const result = withUnsupportedFormatsUnmatched(queryResult([{ options: [['mdl'], ['pid']], required: true }]), [])

      expect(result.credential_matches.mdl).toEqual({ success: false, credential_query_id: 'mdl' })
      expect(result.credential_matches.pid.success).toBe(true)
      expect(result.credential_sets?.[0].matching_options).toEqual([['pid']])
      expect(result.can_be_satisfied).toBe(true)
    })

    test('a required set with only an mso_mdoc option cannot be satisfied', () => {
      const result = withUnsupportedFormatsUnmatched(
        queryResult([
          { options: [['mdl']], required: true },
          { options: [['pid']], required: true },
        ]),
        []
      )

      expect(result.credential_sets?.[0].matching_options).toBeUndefined()
      expect(result.credential_sets?.[1].matching_options).toEqual([['pid']])
      expect(result.can_be_satisfied).toBe(false)
    })

    test('an optional set with only an mso_mdoc option is ignored', () => {
      const result = withUnsupportedFormatsUnmatched(
        queryResult([
          { options: [['pid']], required: true },
          { options: [['mdl']], required: false },
        ]),
        []
      )

      expect(result.credential_sets?.[1].matching_options).toBeUndefined()
      expect(result.can_be_satisfied).toBe(true)
    })

    test('an mso_mdoc query without credential sets cannot be satisfied', () => {
      const result = withUnsupportedFormatsUnmatched(queryResult(), [])

      expect(result.credential_sets).toBeUndefined()
      expect(result.can_be_satisfied).toBe(false)
    })
  })

  test('getCredentialsForRequest leaves unsupported formats unmatched', async () => {
    vi.spyOn(DcqlService.prototype, 'getCredentialsForRequest').mockResolvedValue(
      queryResult([{ options: [['mdl'], ['pid']], required: true }])
    )

    const result = await dcqlFormatService.getCredentialsForRequest(agentContext, {
      proofRecord: proofRecord(),
      requestAttachment: attachment(
        request({
          dcql_query: { credentials: [mdlQuery, pidQuery], credential_sets: [{ options: [['mdl'], ['pid']] }] },
        })
      ),
    })

    expect(result.credential_matches.mdl.success).toBe(false)
    expect(result.credential_sets?.[0].matching_options).toEqual([['pid']])
  })

  describe('request validation', () => {
    test.each([
      ['a nonce with characters that are not URL safe', request({ nonce: 'abc/def' }), "a 'nonce' of URL safe"],
      ['a missing nonce', request({ nonce: undefined }), "a 'nonce' of URL safe"],
      [
        'an audience without the didcomm prefix',
        request({ audience: 'did:example:verifier' }),
        "starts with 'didcomm:'",
      ],
      [
        'an audience that is a DID URL',
        request({ audience: 'didcomm:did:example:verifier#key-1' }),
        'a DID without a path, query or fragment',
      ],
      ['transaction_data', request({ transaction_data: ['abc'] }), "must not have 'transaction_data'"],
      [
        'a query without meta',
        request({ dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] } }),
        "Credential Query 'pid' must have 'meta'",
      ],
      [
        'a dc+sd-jwt query without vct_values',
        request({ dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: {} }] } }),
        "must have 'meta.vct_values'",
      ],
      [
        'a legacy vc+sd-jwt query with only vct_values',
        request({ dcql_query: { credentials: [{ id: 'vc', format: 'vc+sd-jwt', meta: { vct_values: ['A'] } }] } }),
        "must have 'meta.type_values'",
      ],
      [
        'a vc+sd-jwt query with flat type_values',
        request({ dcql_query: { credentials: [{ id: 'vc', format: 'vc+sd-jwt', meta: { type_values: ['A'] } }] } }),
        "must have 'meta.type_values' as an array of string arrays",
      ],
      [
        'a vc+sd-jwt query with type_values that are not strings',
        request({
          dcql_query: { credentials: [{ id: 'vc', format: 'vc+sd-jwt', meta: { type_values: [['A', 1]] } }] },
        }),
        "must have 'meta.type_values' as an array of string arrays",
      ],
    ])('rejects a request with %s', async (_, json, message) => {
      await expect(processRequest(json)).rejects.toThrow(message)
    })

    test.each([
      ['a nonce', { nonce: 'abc' }],
      ['an audience', { audience: 'didcomm:did:example:verifier' }],
    ])('rejects a proposal with %s', async (_, extra) => {
      await expect(
        dcqlFormatService.processProposal(agentContext, {
          attachment: attachment({ dcql_query: { credentials: [pidQuery] }, ...extra }),
          proofRecord: proofRecord(),
        })
      ).rejects.toThrow("must not have a 'nonce' or an 'audience'")
    })

    test.each([
      ['a valid query', pidQuery],
      [
        'a vc+sd-jwt query that also has vct_values',
        { id: 'vc', format: 'vc+sd-jwt', meta: { type_values: [['A']], vct_values: ['A'] } },
      ],
    ])('accepts a proposal with %s', async (_, credentialQuery) => {
      await expect(
        dcqlFormatService.processProposal(agentContext, {
          attachment: attachment({ dcql_query: { credentials: [credentialQuery] } }),
          proofRecord: proofRecord(),
        })
      ).resolves.toBeUndefined()
    })
  })

  describe('getLdpVcHolderDid', () => {
    const credential = (credentialSubject: Array<{ id?: string }>) =>
      new W3cJsonLdVerifiableCredential({
        type: ['VerifiableCredential'],
        issuer: 'did:example:issuer',
        issuanceDate: '2026-01-01T00:00:00Z',
        credentialSubject,
        proof: {
          type: 'Ed25519Signature2018',
          proofPurpose: 'assertionMethod',
          verificationMethod: 'did:example:issuer#key-1',
          created: '2026-01-01T00:00:00Z',
          jws: 'abc',
        },
      })

    test.each([
      ['one subject with a DID', [{ id: 'did:example:holder' }], 'did:example:holder'],
      [
        'two subjects with the same DID',
        [{ id: 'did:example:holder' }, { id: 'did:example:holder' }],
        'did:example:holder',
      ],
      ['a subject whose id is a DID URL', [{ id: 'did:example:holder#key-1' }], undefined],
      ['a subject whose id is not a DID', [{ id: 'https://example.com/holder' }], undefined],
      ['subjects with different DIDs', [{ id: 'did:example:a' }, { id: 'did:example:b' }], undefined],
      ['a subject without id', [{}], undefined],
    ])('returns the holder DID for %s', (_, credentialSubject, expected) => {
      expect(getLdpVcHolderDid(credential(credentialSubject))).toBe(expected)
    })
  })

  describe('ldp_vc verification', () => {
    const holderDid = 'did:example:holder'
    const issuerDid = 'did:example:issuer'
    const { nonce, audience } = request()
    const dereferenceVerificationMethod = vi.fn()
    const getLdpAgentContext = (documentLoader: DocumentLoaderWithContext) =>
      getAgentContext({
        registerInstances: [
          [DidsApi, { dereferenceVerificationMethod }],
          [DidResolverService, {}],
          [JsonLdModuleConfig, new JsonLdModuleConfig({ documentLoader })],
          [
            W3cV2CredentialService,
            { verifyPresentation: vi.fn().mockRejectedValue(new CredoError('verifyPresentation was called')) },
          ],
        ],
      })
    const ldpAgentContext = getLdpAgentContext(defaultDocumentLoader)

    const credential = (overrides: JsonObject = {}): JsonObject => ({
      '@context': [CREDENTIALS_CONTEXT_V2_URL],
      type: ['VerifiableCredential', 'ExampleDegreeCredential'],
      issuer: issuerDid,
      validFrom: '2026-01-01T00:00:00Z',
      credentialSubject: { id: holderDid, degree: 'Bachelor of Science and Arts' },
      proof: {
        type: 'DataIntegrityProof',
        cryptosuite: 'eddsa-jcs-2022',
        verificationMethod: `${issuerDid}#key-1`,
        proofPurpose: 'assertionMethod',
        proofValue: 'z3FXQjecWufY46',
      },
      ...overrides,
    })
    const credentialV11 = (overrides: JsonObject = {}): JsonObject => ({
      '@context': [CREDENTIALS_CONTEXT_V1_URL],
      type: ['VerifiableCredential'],
      issuer: issuerDid,
      issuanceDate: '2026-01-01T00:00:00Z',
      credentialSubject: { id: holderDid },
      proof: {
        type: 'Ed25519Signature2018',
        created: '2026-01-01T00:00:00Z',
        verificationMethod: `${issuerDid}#key-1`,
        proofPurpose: 'assertionMethod',
        jws: 'eyJhbGciOiJFZERTQSJ9..c2ln',
      },
      ...overrides,
    })
    const proof = (overrides: JsonObject = {}): JsonObject => ({
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: `${holderDid}#key-1`,
      proofPurpose: 'authentication',
      challenge: nonce,
      domain: audience,
      proofValue: 'z5vgFc8GSHKP3S',
      ...overrides,
    })
    const proofV11 = (overrides: JsonObject = {}): JsonObject => ({
      type: 'Ed25519Signature2018',
      created: new Date().toISOString(),
      verificationMethod: `${holderDid}#key-1`,
      proofPurpose: 'authentication',
      challenge: nonce,
      domain: audience,
      jws: 'eyJhbGciOiJFZERTQSJ9..c2ln',
      ...overrides,
    })
    const presentation = (overrides: JsonObject = {}): JsonObject => ({
      '@context': [CREDENTIALS_CONTEXT_V2_URL],
      type: ['VerifiablePresentation'],
      holder: holderDid,
      verifiableCredential: [credential()],
      proof: proof(),
      ...overrides,
    })
    const presentationV11 = (overrides: JsonObject = {}): JsonObject =>
      presentation({
        '@context': [CREDENTIALS_CONTEXT_V1_URL],
        verifiableCredential: [credentialV11()],
        proof: proofV11(),
        ...overrides,
      })

    const processLdpVc = (entry: JsonObject, agentContext = ldpAgentContext): Promise<boolean> =>
      dcqlFormatService.processPresentation(agentContext, {
        proofRecord: proofRecord(),
        requestAttachment: attachment(
          request({
            dcql_query: {
              credentials: [
                {
                  id: 'degree',
                  format: 'ldp_vc',
                  meta: { type_values: [['https://www.w3.org/2018/credentials#VerifiableCredential']] },
                },
              ],
            },
          })
        ),
        attachment: attachment({ vp_token: { degree: [entry] } }),
      })

    beforeEach(() => {
      dereferenceVerificationMethod.mockReset()
      vi.spyOn(TrustedIssuerContext, 'ensureTrustedSigner').mockResolvedValue({ trustedIssuer: undefined })
      dereferenceVerificationMethod.mockResolvedValue({
        verificationMethod: getEd25519VerificationKey2018({
          id: `${holderDid}#key-1`,
          controller: holderDid,
          publicJwk: Kms.PublicJwk.fromFingerprint(
            'z6MkvBpZTRb7tjuUF5AkmhG1JDV928hZbg5KAQJcogvhz9ax'
          ) as Kms.PublicJwk<Kms.Ed25519PublicJwk>,
        }),
      })
    })

    test('does not offer an AnonCreds credential in the W3C representation', () => {
      const record = (overrides?: JsonObject) => ({
        record: { firstCredential: W3cJsonLdVerifiableCredential.fromJson(credentialV11(overrides)) },
      })
      const ldpVc = record()
      const anonCreds = record({
        proof: {
          type: 'DataIntegrityProof',
          cryptosuite: 'anoncreds-2023',
          verificationMethod: `${issuerDid}#key-1`,
          proofPurpose: 'assertionMethod',
          proofValue: 'ueyJzaWduYXR1cmUiOnt9fQ',
        },
      })
      const result = (validCredentials: unknown[]): DcqlQueryResult =>
        ({
          credentials: [{ id: 'degree', format: 'ldp_vc' }],
          credential_matches: {
            degree: { success: true, credential_query_id: 'degree', valid_credentials: validCredentials },
          },
          can_be_satisfied: true,
        }) as unknown as DcqlQueryResult

      expect(
        withUnsupportedFormatsUnmatched(result([anonCreds, ldpVc]), [holderDid]).credential_matches.degree
      ).toEqual(expect.objectContaining({ success: true, valid_credentials: [ldpVc] }))
      expect(withUnsupportedFormatsUnmatched(result([anonCreds]), [holderDid]).can_be_satisfied).toBe(false)
    })

    test.each([
      ['a wrong challenge', presentation({ proof: proof({ challenge: 'other' }) })],
      ['a wrong domain', presentation({ proof: proof({ domain: 'didcomm:did:example:other' }) })],
      ['a domain array', presentation({ proof: proof({ domain: [audience] }) })],
      ['a wrong challenge in a VCDM 1.1 presentation', presentationV11({ proof: proofV11({ challenge: 'other' }) })],
      ['a wrong domain in a VCDM 1.1 presentation', presentationV11({ proof: proofV11({ domain: 'other' }) })],
      ['no presentation when holder binding is required', credential()],
    ])('rejects the whole response for %s', async (_, entry) => {
      await expect(processLdpVc(entry)).rejects.toThrow(/^vp_token entry for 'degree' has a wrong 'nonce' or 'aud'$/)
    })

    test.each([
      ['a wrong challenge', presentation({ proof: proof({ challenge: 'other' }) })],
      ['a wrong challenge in a VCDM 1.1 presentation', presentationV11({ proof: proofV11({ challenge: 'other' }) })],
      ['no presentation when holder binding is required', credential()],
      ['no VCDM 1.1 presentation when holder binding is required', credentialV11()],
    ])('discards %s from an untrusted issuer and does not resolve the holder DID', async (_, entry) => {
      vi.spyOn(TrustedIssuerContext, 'ensureTrustedSigner').mockRejectedValue(new CredoError('Issuer is not trusted'))

      await expect(processLdpVc(entry)).rejects.toThrow('Discarded presentations: degree: Issuer is not trusted')
      expect(dereferenceVerificationMethod).not.toHaveBeenCalled()
    })

    const statusEntry = (type: string): JsonObject => ({ id: 'https://example.com/status#1', type })
    const unbundledContext = 'https://www.w3.org/ns/credentials/examples/v2'

    test.each([
      [
        'a proof purpose other than authentication',
        presentation({ proof: proof({ proofPurpose: 'assertionMethod' }) }),
        "ldp_vc presentation proof must have 'proofPurpose' 'authentication'",
      ],
      [
        'two proofs',
        presentation({ proof: [proof(), proof()] }),
        'ldp_vc presentation must have exactly one Data Integrity proof',
      ],
      [
        'two credentials',
        presentation({ verifiableCredential: [credential(), credential()] }),
        'ldp_vc presentation must hold exactly one Data Integrity credential',
      ],
      [
        'a holder that is not the holder DID',
        presentation({ holder: 'did:example:other' }),
        "ldp_vc presentation holder 'did:example:other' is not the holder DID 'did:example:holder'",
      ],
      [
        'subjects with different DIDs',
        presentation({
          verifiableCredential: [credential({ credentialSubject: [{ id: holderDid }, { id: 'did:example:other' }] })],
        }),
        'ldp_vc credential has no holder DID',
      ],
      [
        'a verification method of another DID',
        presentation({ proof: proof({ verificationMethod: 'did:example:other#key-1' }) }),
        "ldp_vc presentation proof 'verificationMethod' must be a DID URL of the holder DID",
      ],
      [
        'a credentialStatus',
        presentation({
          verifiableCredential: [credential({ credentialStatus: statusEntry('BitstringStatusListEntry') })],
        }),
        "ldp_vc credential 'credentialStatus' cannot be checked",
      ],
      [
        'a VCDM 1.1 credentialStatus',
        presentationV11({
          verifiableCredential: [credentialV11({ credentialStatus: statusEntry('StatusList2021Entry') })],
        }),
        "ldp_vc credential 'credentialStatus' cannot be checked",
      ],
      [
        'a credential context that is not bundled',
        presentation({
          verifiableCredential: [credential({ '@context': [CREDENTIALS_CONTEXT_V2_URL, unbundledContext] })],
        }),
        `ldp_vc context '${unbundledContext}' is not bundled with Credo`,
      ],
      [
        'an @import in the credential context',
        presentation({
          verifiableCredential: [
            credential({ '@context': [CREDENTIALS_CONTEXT_V2_URL, { '@import': unbundledContext }] }),
          ],
        }),
        `ldp_vc context '${unbundledContext}' is not bundled with Credo`,
      ],
      [
        'a VCDM 1.1 presentation context that is not bundled',
        presentationV11({ '@context': [CREDENTIALS_CONTEXT_V1_URL, unbundledContext] }),
        `ldp_vc context '${unbundledContext}' is not bundled with Credo`,
      ],
      [
        'a VCDM 1.1 credential context that is not bundled',
        presentationV11({
          verifiableCredential: [credentialV11({ '@context': [CREDENTIALS_CONTEXT_V1_URL, unbundledContext] })],
        }),
        `ldp_vc context '${unbundledContext}' is not bundled with Credo`,
      ],
    ])('discards a presentation with %s', async (_, entry, message) => {
      await expect(processLdpVc(entry)).rejects.toThrow(`Discarded presentations: degree: ${message}`)
    })

    test.each([
      ['a bundled context with a fragment', 'https://w3id.org/security/data-integrity/v2#', defaultDocumentLoader],
      ['a context that a custom documentLoader has to load', unbundledContext, vi.fn()],
    ])('verifies a presentation with %s', async (_, context, documentLoader) => {
      const entry = presentation({ '@context': [CREDENTIALS_CONTEXT_V2_URL, context] })

      await expect(processLdpVc(entry, getLdpAgentContext(documentLoader))).rejects.toThrow(
        'Discarded presentations: degree: verifyPresentation was called'
      )
    })

    test("resolves the proof key from the holder DID's authentication relationship", async () => {
      dereferenceVerificationMethod.mockRejectedValue(new CredoError('not in authentication'))

      await expect(processLdpVc(presentation())).rejects.toThrow(
        'Discarded presentations: degree: not in authentication'
      )
      expect(dereferenceVerificationMethod).toHaveBeenCalledWith(`${holderDid}#key-1`, {
        allowedPurposes: ['authentication'],
      })
    })
  })
})
