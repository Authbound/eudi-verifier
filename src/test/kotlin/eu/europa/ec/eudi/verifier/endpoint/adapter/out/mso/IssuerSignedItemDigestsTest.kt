/*
 * Copyright (c) 2023 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.verifier.endpoint.adapter.out.mso

import COSE.AlgorithmID
import COSE.OneKey
import arrow.core.nonEmptyListOf
import cbor.Cbor
import eu.europa.ec.eudi.verifier.endpoint.adapter.out.cert.CertOps
import eu.europa.ec.eudi.verifier.endpoint.adapter.out.cert.CertOps.toCertificate
import eu.europa.ec.eudi.verifier.endpoint.adapter.out.cert.ProvideTrustSource
import eu.europa.ec.eudi.verifier.endpoint.adapter.out.cert.X5CShouldBe
import eu.europa.ec.eudi.verifier.endpoint.domain.Clock
import id.walt.mdoc.COSECryptoProviderKeyInfo
import id.walt.mdoc.SimpleCOSECryptoProvider
import id.walt.mdoc.dataelement.DataElement
import id.walt.mdoc.dataelement.EncodedCBORElement
import id.walt.mdoc.dataelement.MapElement
import id.walt.mdoc.dataelement.toDataElement
import id.walt.mdoc.dataretrieval.DeviceResponse
import id.walt.mdoc.doc.MDoc
import id.walt.mdoc.doc.MDocBuilder
import id.walt.mdoc.issuersigned.IssuerSignedItem
import id.walt.mdoc.mso.DeviceKeyInfo
import id.walt.mdoc.mso.ValidityInfo
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.Instant
import kotlinx.serialization.decodeFromByteArray
import org.bouncycastle.asn1.x500.X500Name
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Every issuer-signed item of an mdoc must match the digest the issuer signed for it in the MSO (ISO 18013-5 section
 * 9.1.2.4), whatever its position. Each document here carries a valid issuer signature over its MSO.
 */
class IssuerSignedItemDigestsTest {
    private val root = CertOps.genTrustAnchor(SIGN_ALG, X500Name("CN=Item Digests Root"))
    private val issuerKeyPair = p256KeyPair()
    private val issuerCertificate =
        CertOps
            .createEndEntity(root.second, root.first.private, SIGN_ALG, issuerKeyPair.public, X500Name("CN=Item Digests Issuer"))
            .toCertificate()
    private val validator =
        DocumentValidator(
            clock = Clock.System,
            provideTrustSource = ProvideTrustSource.forAll(X5CShouldBe.Trusted(nonEmptyListOf(root.second.toCertificate()))),
            statusListTokenValidator = null,
        )

    @Test
    fun `an item that differs from its signed digest is refused in any position`() =
        runTest {
            mapOf(
                "the second item's value changed" to
                    issued(AGE_ITEMS) { it.changed(AV, 1) { item -> item.copy(elementValue = true.toDataElement()) } },
                "a made-up item appended under a signed digest id" to
                    issued(AGE_ITEMS) {
                        it.plus(AV, IssuerSignedItem.createWithRandomSalt(1u, "age_over_21", true.toDataElement()))
                    },
                "only the second namespace's second item changed" to
                    issued(AGE_ITEMS + (OTHER to OTHER_ITEMS)) {
                        it.changed(OTHER, 1) { item -> item.copy(elementValue = "XX".toDataElement()) }
                    },
                "a digest id the MSO does not list" to
                    issued(AGE_ITEMS) { it.changed(AV, 1) { item -> item.copy(digestID = 99.toDataElement()) } },
                "a signed item moved to a namespace the issuer did not sign" to
                    issued(AGE_ITEMS) { it + ("unsigned.namespace" to listOf(requireNotNull(it[AV])[1])) },
            ).mapValues { (_, document) -> validator.ensureValid(document).leftOrNull()?.toList() }
                .filterValues { it != listOf(DocumentError.InvalidIssuerSignedItems) }
                .let { notRefused -> assertEquals(emptyMap(), notRefused, "Not refused as InvalidIssuerSignedItems") }
        }

    @Test
    fun `genuine documents stay accepted`() =
        runTest {
            mapOf(
                "one item" to issued(mapOf(AV to mapOf("age_over_18" to true.toDataElement()))),
                "several items" to issued(AGE_ITEMS),
                "two namespaces" to issued(AGE_ITEMS + (OTHER to OTHER_ITEMS)),
                "selectively disclosed, without the middle item" to
                    issued(AGE_ITEMS) { it + (AV to requireNotNull(it[AV]).filterIndexed { index, _ -> index != 1 }) },
                "selectively disclosed, only the last item" to
                    issued(AGE_ITEMS) { it + (AV to listOf(requireNotNull(it[AV]).last())) },
                "an empty namespace, which discloses nothing" to
                    issued(AGE_ITEMS) { it + ("unsigned.namespace" to emptyList()) },
            ).forEach { (case, document) ->
                assertTrue(validator.ensureValid(document).isRight(), case)
            }
        }

    /** A document the issuer signed with [items], presented as [present] changes its issuer-signed namespaces. */
    private fun issued(
        items: Map<String, Map<String, DataElement>>,
        present: (Map<String, List<EncodedCBORElement>>) -> Map<String, List<EncodedCBORElement>> = { it },
    ): MDoc {
        val builder = MDocBuilder(AV)
        items.forEach { (namespace, values) -> values.forEach { (name, value) -> builder.addItemToSign(namespace, name, value) } }
        val issuerKeyInfo =
            COSECryptoProviderKeyInfo(
                ISSUER_KEY_ID,
                AlgorithmID.ECDSA_256,
                issuerKeyPair.public,
                issuerKeyPair.private,
                listOf(issuerCertificate),
                listOf(root.second.toCertificate()),
            )
        val now = Instant.fromEpochSeconds(System.currentTimeMillis() / 1000)
        val deviceKey = p256KeyPair().public
        val signed =
            builder.sign(
                ValidityInfo(now, Instant.fromEpochSeconds(now.epochSeconds - 3600), Instant.fromEpochSeconds(now.epochSeconds + 86400)),
                DeviceKeyInfo(Cbor.decodeFromByteArray<MapElement>(OneKey(deviceKey, null).AsCBOR().EncodeToBytes())),
                SimpleCOSECryptoProvider(listOf(issuerKeyInfo)),
                ISSUER_KEY_ID,
            )
        val presented =
            signed.copy(issuerSigned = signed.issuerSigned.copy(nameSpaces = present(signed.issuerSigned.nameSpaces.orEmpty())))
        return DeviceResponse.decodeFromCborBase64Url(DeviceResponse(listOf(presented)).toCBORBase64URL().trimEnd('='))
            .documents
            .single()
    }

    private fun p256KeyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun Map<String, List<EncodedCBORElement>>.changed(
        namespace: String,
        index: Int,
        change: (IssuerSignedItem) -> IssuerSignedItem,
    ): Map<String, List<EncodedCBORElement>> {
        val items = requireNotNull(this[namespace]).toMutableList()
        items[index] = EncodedCBORElement(change(items[index].decode<IssuerSignedItem>()).toMapElement())
        return this + (namespace to items)
    }

    private fun Map<String, List<EncodedCBORElement>>.plus(
        namespace: String,
        item: IssuerSignedItem,
    ): Map<String, List<EncodedCBORElement>> =
        this + (namespace to requireNotNull(this[namespace]) + EncodedCBORElement(item.toMapElement()))

    private companion object {
        const val SIGN_ALG = "SHA256withECDSA"
        const val ISSUER_KEY_ID = "issuer"
        const val AV = "eu.europa.ec.av.1"
        const val OTHER = "org.example.other.1"
        val AGE_ITEMS =
            mapOf(
                AV to
                    mapOf(
                        "issuing_country" to "FI".toDataElement(),
                        "age_over_18" to false.toDataElement(),
                        "age_over_21" to false.toDataElement(),
                    ),
            )
        val OTHER_ITEMS = mapOf("document_number" to "A1".toDataElement(), "issuing_authority" to "Example".toDataElement())
    }
}
