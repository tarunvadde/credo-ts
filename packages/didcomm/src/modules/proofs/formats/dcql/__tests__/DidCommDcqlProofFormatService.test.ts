import type { DcqlQueryResult, JsonObject, JsonValue } from '@credo-ts/core'
import {
  CREDENTIALS_CONTEXT_V1_URL,
  CREDENTIALS_CONTEXT_V2_URL,
  DcqlService,
  DidResolverService,
  DidsApi,
  getEd25519VerificationKey2018,
  Kms,
  W3cJsonLdVerifiableCredential,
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
    const ldpAgentContext = getAgentContext({
      registerInstances: [
        [DidsApi, { dereferenceVerificationMethod }],
        [DidResolverService, {}],
      ],
    })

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

    const processLdpVc = (entry: JsonObject): Promise<boolean> =>
      dcqlFormatService.processPresentation(ldpAgentContext, {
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

    const statusEntry = (type: string): JsonObject => ({ id: 'https://example.com/status#1', type })

    test.each([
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
    ])('discards a presentation with %s', async (_, entry, message) => {
      await expect(processLdpVc(entry)).rejects.toThrow(`Discarded presentations: degree: ${message}`)
    })
  })
})
