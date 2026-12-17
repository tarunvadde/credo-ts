import type { DcqlQuery } from 'dcql'
import { Subject } from 'rxjs'
import { InMemoryStorageService } from '../../../../../../tests/InMemoryStorageService'
import { agentDependencies, getAgentContext } from '../../../../tests'
import { AgentContext } from '../../../agent'
import { InjectionSymbols } from '../../../constants'
import type { NonEmptyArray } from '../../../types'
import {
  DidDocumentBuilder,
  DidsApi,
  getEd25519VerificationKey2018,
  getEd25519VerificationKey2020,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018,
  VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020,
  VerificationMethod,
} from '../../dids'
import { Ed25519PublicJwk, PublicJwk } from '../../kms'
import { MdocApi } from '../../mdoc'
import { type SdJwtVc, SdJwtVcApi, type SdJwtVcPayload } from '../../sd-jwt-vc'
import {
  ClaimFormat,
  SignatureSuiteRegistry,
  W3cCredentialRecord,
  W3cCredentialRepository,
  W3cCredentialService,
  W3cV2CredentialRecord,
  W3cV2CredentialRepository,
  W3cV2CredentialService,
  W3cV2EnvelopedVerifiableCredential,
  W3cV2SdJwtVerifiableCredential,
} from '../../vc'
import { CredoDidKeyDiVcEncoded } from '../../vc/data-integrity/__tests__/fixtures/credo-di-vc'
import { CredoEs256DidJwkJwtVc } from '../../vc/jwt-vc/__tests__/fixtures/credo-jwt-vc'
import { CredoEs256DidJwkJwtVc as CredoEs256DidJwkJwtVcV2 } from '../../vc/jwt-vc/__tests__/fixtures/credo-jwt-vc-v2'
import { Ed25519Signature2018Fixtures } from '../../vc/linked-data-proofs/__tests__/fixtures'
import { Ed25519Signature2018, Ed25519Signature2020 } from '../../vc/linked-data-proofs/signature-suites'
import { DcqlError } from '../DcqlError'
import { DcqlService } from '../DcqlService'

const dcqlService = new DcqlService()

describe('DcqlService', () => {
  describe('getCredentialsForRequest', () => {
    test.each([false, true])('retrieves LDP credentials with JWT queries present: %s', async (includeJwt) => {
      const storage = new InMemoryStorageService()
      const agentContext = getAgentContext({
        registerInstances: [
          [InjectionSymbols.StorageService, storage],
          [InjectionSymbols.AgentDependencies, agentDependencies],
          [InjectionSymbols.Stop$, new Subject<boolean>()],
          [MdocApi, { findAllByQuery: vi.fn().mockResolvedValue([]) }],
          [SdJwtVcApi, { findAllByQuery: vi.fn().mockResolvedValue([]) }],
        ],
      })
      const repository = agentContext.resolve(W3cCredentialRepository)
      agentContext.dependencyManager.registerInstance(W3cCredentialRepository, repository)
      const findByQuery = vi.spyOn(repository, 'findByQuery')
      const expandedTypes: NonEmptyArray<string> = [
        'https://www.w3.org/2018/credentials#VerifiableCredential',
        'https://example.org/UniversityDegreeCredential',
      ]
      const ldpRecord = new W3cCredentialRecord({
        credentialInstances: [{ credential: Ed25519Signature2018Fixtures.TEST_LD_DOCUMENT_SIGNED }],
        tags: { expandedTypes },
      })
      const jwtRecord = new W3cCredentialRecord({
        credentialInstances: [{ credential: CredoEs256DidJwkJwtVc }],
      })
      await storage.save(agentContext, ldpRecord)
      await storage.save(agentContext, jwtRecord)

      const credentials: DcqlQuery['credentials'] = [
        {
          id: 'ldp',
          format: 'ldp_vc',
          multiple: false,
          require_cryptographic_holder_binding: false,
          meta: { type_values: [expandedTypes, ['https://example.org/OtherCredential']] },
        },
      ]
      if (includeJwt) {
        credentials.push({
          id: 'jwt',
          format: 'jwt_vc_json',
          multiple: false,
          require_cryptographic_holder_binding: true,
          meta: { type_values: [['OpenBadgeCredential']] },
        })
      }

      const result = await dcqlService.getCredentialsForRequest(agentContext, { credentials })

      expect(findByQuery).toHaveBeenCalledWith(agentContext, {
        claimFormat: ClaimFormat.LdpVc,
        $or: [{ expandedTypes }, { expandedTypes: ['https://example.org/OtherCredential'] }],
      })
      expect(result.credential_matches.ldp).toMatchObject({
        success: true,
        valid_credentials: [{ record: { id: ldpRecord.id } }],
      })
      if (includeJwt) {
        expect(findByQuery).toHaveBeenCalledWith(agentContext, {
          claimFormat: ClaimFormat.JwtVc,
          $or: [{ types: ['OpenBadgeCredential'] }],
        })
        expect(result.credential_matches.jwt).toMatchObject({
          success: true,
          valid_credentials: [{ record: { id: jwtRecord.id } }],
        })
      }
    })
  })

  describe('ldp_vc query for VC Data Model 2.0 Data Integrity credentials', () => {
    const expandedTypes: NonEmptyArray<string> = [
      'https://www.w3.org/2018/credentials#VerifiableCredential',
      'https://www.w3.org/ns/credentials/issuer-dependent#ExampleCredential',
    ]
    const dcqlQuery: DcqlQuery = {
      credentials: [
        {
          id: 'ldp',
          format: 'ldp_vc',
          multiple: false,
          require_cryptographic_holder_binding: true,
          meta: { type_values: [expandedTypes] },
          claims: [{ path: ['credentialSubject', 'name'], values: ['Jane Doe'] }],
        },
      ],
    }

    function setup(getExpandedTypesForCredential: (...args: unknown[]) => Promise<string[]>) {
      const storage = new InMemoryStorageService()
      const agentContext = getAgentContext({
        registerInstances: [
          [InjectionSymbols.StorageService, storage],
          [InjectionSymbols.AgentDependencies, agentDependencies],
          [InjectionSymbols.Stop$, new Subject<boolean>()],
          [MdocApi, { findAllByQuery: vi.fn().mockResolvedValue([]) }],
          [SdJwtVcApi, { findAllByQuery: vi.fn().mockResolvedValue([]) }],
          [W3cV2CredentialService, { getExpandedTypesForCredential }],
        ],
      })
      const repository = agentContext.resolve(W3cV2CredentialRepository)
      agentContext.dependencyManager.registerInstance(W3cV2CredentialRepository, repository)

      return { agentContext, storage, findByQuery: vi.spyOn(repository, 'findByQuery') }
    }

    function createRecord(tags?: { expandedTypes: string[] }) {
      const record = new W3cV2CredentialRecord({ credentialInstances: [{ credential: CredoDidKeyDiVcEncoded }] })
      if (tags) record.setTags(tags)
      return record
    }

    test('matches a record with the expanded types tag without expanding its types', async () => {
      const getExpandedTypesForCredential = vi.fn()
      const { agentContext, storage, findByQuery } = setup(getExpandedTypesForCredential)
      const diRecord = createRecord({ expandedTypes })
      await storage.save(agentContext, diRecord)

      const result = await dcqlService.getCredentialsForRequest(agentContext, dcqlQuery)

      expect(findByQuery).toHaveBeenCalledWith(agentContext, { claimFormat: ClaimFormat.DiVc })
      expect(getExpandedTypesForCredential).not.toHaveBeenCalled()
      expect(result.credential_matches.ldp).toMatchObject({
        success: true,
        valid_credentials: [{ record: { id: diRecord.id } }],
      })
    })

    test('expands the types of a record without the expanded types tag', async () => {
      const getExpandedTypesForCredential = vi.fn().mockResolvedValue(expandedTypes)
      const { agentContext, storage } = setup(getExpandedTypesForCredential)
      const diRecord = createRecord()
      await storage.save(agentContext, diRecord)

      const result = await dcqlService.getCredentialsForRequest(agentContext, dcqlQuery)

      expect(getExpandedTypesForCredential).toHaveBeenCalledTimes(1)
      expect(result.credential_matches.ldp).toMatchObject({
        success: true,
        valid_credentials: [{ record: { id: diRecord.id } }],
      })
      expect(dcqlService.selectCredentialsForRequest(result)).toEqual({
        ldp: [
          {
            claimFormat: ClaimFormat.DiVc,
            credentialRecord: expect.objectContaining({ id: diRecord.id }),
            disclosedPayload: expect.objectContaining({
              credentialSubject: expect.objectContaining({ name: 'Jane Doe' }),
            }),
          },
        ],
      })
    })

    test('a record whose types cannot be expanded does not fail the query for the other records', async () => {
      const getExpandedTypesForCredential = vi.fn().mockRejectedValue(new Error('context not found'))
      const { agentContext, storage } = setup(getExpandedTypesForCredential)
      const taggedRecord = createRecord({ expandedTypes })
      const untaggedRecord = createRecord()
      await storage.save(agentContext, taggedRecord)
      await storage.save(agentContext, untaggedRecord)

      const result = await dcqlService.getCredentialsForRequest(agentContext, dcqlQuery)

      expect(getExpandedTypesForCredential).toHaveBeenCalledTimes(1)
      expect(result.credential_matches.ldp.valid_credentials).toHaveLength(1)
      expect(result.credential_matches.ldp).toMatchObject({
        success: true,
        valid_credentials: [{ record: { id: taggedRecord.id } }],
      })
    })

    test('throws for a VC Data Model 2.0 record that is not a Data Integrity or SD-JWT credential', async () => {
      const { agentContext, findByQuery } = setup(vi.fn())
      findByQuery.mockResolvedValue([
        new W3cV2CredentialRecord({ credentialInstances: [{ credential: CredoEs256DidJwkJwtVcV2 }] }),
      ])

      await expect(dcqlService.getCredentialsForRequest(agentContext, dcqlQuery)).rejects.toThrow(
        new DcqlError(`Unsupported W3C VC 2.0 claim format '${ClaimFormat.JwtW3cVc}'`)
      )
    })
  })

  describe('createPresentation for a VC Data Model 2.0 Data Integrity credential', () => {
    // The subject of the fixture credential
    const holderDid = 'did:key:z6MkqgkLrRyLg6bqk27djwbbaQWgaSYgFVCKq9YKxZbNkpVv'
    const verificationMethodId = `${holderDid}#key-1`
    const publicJwk = PublicJwk.fromFingerprint(
      'z6MkqgkLrRyLg6bqk27djwbbaQWgaSYgFVCKq9YKxZbNkpVv'
    ) as PublicJwk<Ed25519PublicJwk>

    test('signs a di_vp with the holder key and puts the JSON object in the vp_token', async () => {
      const verificationMethod = getEd25519VerificationKey2020({
        id: verificationMethodId,
        controller: holderDid,
        publicJwk,
      })
      const didDocument = new DidDocumentBuilder(holderDid)
        .addVerificationMethod(verificationMethod)
        .addAuthentication(verificationMethodId)
        .build()

      const securedPresentation = { '@context': ['https://www.w3.org/ns/credentials/v2'], proof: {} }
      const signPresentation = vi.fn().mockResolvedValue({ securedPresentation })
      const storage = new InMemoryStorageService()
      const agentContext = getAgentContext({
        registerInstances: [
          [InjectionSymbols.StorageService, storage],
          [InjectionSymbols.AgentDependencies, agentDependencies],
          [InjectionSymbols.Stop$, new Subject<boolean>()],
          [DidsApi, { resolveDidDocument: vi.fn().mockResolvedValue(didDocument) }],
          [W3cV2CredentialService, { signPresentation }],
        ],
      })

      const credentialRecord = new W3cV2CredentialRecord({
        credentialInstances: [{ credential: CredoDidKeyDiVcEncoded }],
      })
      await storage.save(agentContext, credentialRecord)

      const { encodedDcqlPresentation } = await dcqlService.createPresentation(agentContext, {
        credentialQueryToCredential: {
          ldp: [{ claimFormat: ClaimFormat.DiVc, credentialRecord, disclosedPayload: {} }],
        },
        challenge: 'challenge',
        domain: 'example.com',
      })

      // The cryptosuite is left to the credential service, which chooses one for the key
      const [, signOptions] = signPresentation.mock.calls[0]
      expect(signOptions).toMatchObject({
        format: ClaimFormat.DiVp,
        verificationMethod: verificationMethodId,
        challenge: 'challenge',
        domain: 'example.com',
      })
      expect(signOptions.cryptosuite).toBeUndefined()
      expect(encodedDcqlPresentation).toEqual({ ldp: [securedPresentation] })
    })
  })

  describe('createPresentation for ldp_vc', () => {
    const holderDid = 'did:example:holder'
    const verificationMethodId = `${holderDid}#key-1`
    const publicJwk = PublicJwk.fromFingerprint(
      'z6MkvBpZTRb7tjuUF5AkmhG1JDV928hZbg5KAQJcogvhz9ax'
    ) as PublicJwk<Ed25519PublicJwk>

    const createPresentation = async (verificationMethodType: string) => {
      const getVerificationMethod =
        verificationMethodType === VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018
          ? getEd25519VerificationKey2018
          : getEd25519VerificationKey2020
      // Overriding the type of a 2020 method gives a Multikey method, which also uses publicKeyMultibase
      const verificationMethod = new VerificationMethod({
        ...getVerificationMethod({ id: verificationMethodId, controller: holderDid, publicJwk }),
        type: verificationMethodType,
      })
      const didDocument = new DidDocumentBuilder(holderDid)
        .addVerificationMethod(verificationMethod)
        .addAuthentication(verificationMethodId)
        .build()

      const signPresentation = vi.fn().mockResolvedValue({ encoded: {} })
      const storage = new InMemoryStorageService()
      const agentContext = getAgentContext({
        registerInstances: [
          [InjectionSymbols.StorageService, storage],
          [InjectionSymbols.AgentDependencies, agentDependencies],
          [InjectionSymbols.Stop$, new Subject<boolean>()],
          [DidsApi, { resolveDidDocument: vi.fn().mockResolvedValue(didDocument) }],
          [W3cCredentialService, { signPresentation }],
          [
            SignatureSuiteRegistry,
            new SignatureSuiteRegistry([
              {
                suiteClass: Ed25519Signature2018,
                proofType: 'Ed25519Signature2018',
                verificationMethodTypes: [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018],
                supportedPublicJwkTypes: [Ed25519PublicJwk],
              },
              {
                suiteClass: Ed25519Signature2020,
                proofType: 'Ed25519Signature2020',
                verificationMethodTypes: [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020],
                supportedPublicJwkTypes: [Ed25519PublicJwk],
              },
            ]),
          ],
        ],
      })

      const credentialRecord = new W3cCredentialRecord({
        credentialInstances: [
          {
            credential: {
              ...Ed25519Signature2018Fixtures.TEST_LD_DOCUMENT_SIGNED,
              credentialSubject: {
                ...Ed25519Signature2018Fixtures.TEST_LD_DOCUMENT_SIGNED.credentialSubject,
                id: holderDid,
              },
            },
          },
        ],
      })
      await storage.save(agentContext, credentialRecord)

      await dcqlService.createPresentation(agentContext, {
        credentialQueryToCredential: {
          ldp: [{ claimFormat: ClaimFormat.LdpVc, credentialRecord, disclosedPayload: {} }],
        },
        challenge: 'challenge',
        domain: 'example.com',
      })

      return signPresentation
    }

    test.each([
      [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2018, 'Ed25519Signature2018'],
      [VERIFICATION_METHOD_TYPE_ED25519_VERIFICATION_KEY_2020, 'Ed25519Signature2020'],
    ])('signs with the suite for a %s authentication method', async (verificationMethodType, proofType) => {
      const signPresentation = await createPresentation(verificationMethodType)

      expect(signPresentation).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ format: ClaimFormat.LdpVp, proofType, verificationMethod: verificationMethodId })
      )
    })

    test('throws when no suite supports the authentication method type', async () => {
      await expect(createPresentation('Multikey')).rejects.toThrow(
        new DcqlError("No signature suite supports the verification method type 'Multikey'")
      )
    })
  })

  test('assertValidPresentation', async () => {
    await expect(
      dcqlService.assertValidDcqlPresentation(
        {} as AgentContext,
        {
          something: [
            {
              claimFormat: ClaimFormat.SdJwtDc,
              header: {},
              payload: {
                vct: 'something',
              } as SdJwtVcPayload,
              prettyClaims: {
                vct: 'something',
                age_over_21: true,
              },
              kbJwt: { header: {}, payload: {} },
            } satisfies Partial<SdJwtVc> as unknown as SdJwtVc,
          ],
        },
        {
          credentials: [
            {
              format: 'dc+sd-jwt',
              multiple: false,
              require_cryptographic_holder_binding: true,
              id: 'something',
              claims: [
                {
                  path: ['age_over_18'],
                },
              ],
              meta: {
                vct_values: ['something'],
              },
            },
          ],
        }
      )
    ).rejects.toThrow(
      new DcqlError('Presentations do not satisfy the DCQL query.', {
        additionalMessages: [
          `Presentation at index 0 does not match query credential 'something'. {
  "claims": [
    {
      "age_over_18": [
        "Expected claim 'age_over_18' to be defined"
      ]
    }
  ]
}`,
        ],
      })
    )
  })

  test('assertValidPresentation rejects a presentation without holder binding when the query requires it', async () => {
    const presentation = {
      claimFormat: ClaimFormat.SdJwtDc,
      header: {},
      payload: { vct: 'something' } as SdJwtVcPayload,
      prettyClaims: { vct: 'something', age_over_18: true },
    } satisfies Partial<SdJwtVc> as unknown as SdJwtVc
    const query = (
      requireCryptographicHolderBinding: boolean
    ): Parameters<typeof dcqlService.assertValidDcqlPresentation>[2] => ({
      credentials: [
        {
          format: 'dc+sd-jwt',
          multiple: false,
          require_cryptographic_holder_binding: requireCryptographicHolderBinding,
          id: 'something',
          claims: [{ path: ['age_over_18'] }],
          meta: { vct_values: ['something'] },
        },
      ],
    })

    await expect(
      dcqlService.assertValidDcqlPresentation({} as AgentContext, { something: [presentation] }, query(true))
    ).rejects.toThrow(DcqlError)
    await expect(
      dcqlService.assertValidDcqlPresentation({} as AgentContext, { something: [presentation] }, query(false))
    ).resolves.toBeDefined()
  })

  describe('cryptographic holder binding of a presentation', () => {
    const subjectId = 'did:example:holder'
    const cnf = { kid: 'did:example:holder#key-1' }
    const agentContext = {
      dependencyManager: { resolve: () => ({ getExpandedTypesForCredential: async () => [] }) },
    } as unknown as AgentContext

    const sdJwtVc = (kbJwt?: object) =>
      ({ claimFormat: ClaimFormat.SdJwtDc, header: {}, payload: { vct: 'vct' }, prettyClaims: {}, kbJwt }) as unknown

    const w3cV1Presentation = (claimFormat: ClaimFormat.JwtVp | ClaimFormat.LdpVp, credentialSubjectIds: string[]) => ({
      claimFormat,
      verifiableCredential: [{ credentialSubjectIds, jsonCredential: {}, type: [] }],
    })

    const w3cV2SdJwtPresentation = (options: { cnf?: object; credentialSubjectIds: string[] }) => ({
      claimFormat: ClaimFormat.SdJwtW3cVp,
      resolvedPresentation: {
        verifiableCredential: Object.create(W3cV2EnvelopedVerifiableCredential.prototype, {
          envelopedCredential: {
            value: Object.create(W3cV2SdJwtVerifiableCredential.prototype, {
              sdJwt: { value: { prettyClaims: { cnf: options.cnf } } },
              resolvedCredential: { value: { credentialSubjectIds: options.credentialSubjectIds } },
            }),
          },
          resolvedCredential: { value: { type: ['VerifiableCredential'], toJSON: () => ({}) } },
        }),
      },
    })

    test.each([
      ['dc+sd-jwt with a KB-JWT', 'dc+sd-jwt', sdJwtVc({ header: {}, payload: {} }), true],
      ['dc+sd-jwt without a KB-JWT', 'dc+sd-jwt', sdJwtVc(), false],
      ['jwt_vc_json with a subject id', 'jwt_vc_json', w3cV1Presentation(ClaimFormat.JwtVp, [subjectId]), true],
      ['jwt_vc_json without a subject id', 'jwt_vc_json', w3cV1Presentation(ClaimFormat.JwtVp, []), false],
      ['ldp_vc with a subject id', 'ldp_vc', w3cV1Presentation(ClaimFormat.LdpVp, [subjectId]), true],
      ['ldp_vc without a subject id', 'ldp_vc', w3cV1Presentation(ClaimFormat.LdpVp, []), false],
      [
        'vc+sd-jwt with cnf and a subject id',
        'vc+sd-jwt',
        w3cV2SdJwtPresentation({ cnf, credentialSubjectIds: [subjectId] }),
        true,
      ],
      ['vc+sd-jwt with cnf', 'vc+sd-jwt', w3cV2SdJwtPresentation({ cnf, credentialSubjectIds: [] }), true],
      ['vc+sd-jwt with a subject id', 'vc+sd-jwt', w3cV2SdJwtPresentation({ credentialSubjectIds: [subjectId] }), true],
      [
        'vc+sd-jwt without cnf and subject id',
        'vc+sd-jwt',
        w3cV2SdJwtPresentation({ credentialSubjectIds: [] }),
        false,
      ],
    ])('%s', async (_, format, presentation, cryptographicHolderBinding) => {
      const representation = await dcqlService.getDcqlCredentialRepresentation(
        agentContext,
        presentation as never,
        { id: 'query', format, multiple: false, require_cryptographic_holder_binding: true } as never
      )

      expect(representation.cryptographic_holder_binding).toBe(cryptographicHolderBinding)
    })
  })
})
