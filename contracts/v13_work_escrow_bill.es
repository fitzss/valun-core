{
  // Valun V13: Negotiable Proof-Gated Industrial Real Bill (Ergo 6.0.8 L1)
  //
  // On-chain commercial paper ("Bill of Exchange") for autonomous agents & verifiable production:
  //   - Backed by deterministic work/compute predicate hash (R6) + native 2-of-3 Sigma witness quorum (R5).
  //   - Action 0 (FACTOR / ENDORSE): Current beneficiary atomically endorses this live bill to a
  //     V12 Autonomous Bank or competing Discount House in exchange for instant ERG cash in the
  //     exact same eUTXO transaction (with optional L1 anti-fire-sale floor protection).
  //   - Action 1 (SETTLE ON PROOF): Native Ergo `atLeast(2, ...)` witness threshold proof settles
  //     100% of face value directly to the current beneficiary (permissionlessly to P2PK, or
  //     atomically into a V12 Bank Vault / V13 Syndicate Pool when co-signed by beneficiary).
  //   - Action 2 (MATURITY RECLAIM): Buyer unilaterally reclaims 100% of ERG if unproven by maturity.
  //   - Action 3 (COOPERATIVE SETTLE / CANCEL): Instant 2-of-2 settlement between Buyer & Beneficiary.
  //
  // Box Layout:
  //   R4: Coll[Byte] (66B) — buyerPk33 || beneficiaryPk33 (rotates on Action 0 endorsement)
  //   R5: Coll[Byte] (99B) — witness1Pk33 || witness2Pk33 || witness3Pk33 (immutable)
  //   R6: Coll[Byte] (32B) — predicateHash32 = blake2b256(repo_base_sha || test_spec) (immutable)
  //   R7: Coll[Long] (3)   — [maturityHeight, minFactorFloorNanoErg, endorsementCount]
  //   R8: Coll[Byte] (32B) — billId32 (immutable commercial bill identifier)
  //
  // Context Variables:
  //   #0: Byte — action (0=factor_endorse, 1=settle_on_proof, 2=maturity_reclaim, 3=cooperative_close)

  val action = getVar[Byte](0).get

  val parties = SELF.R4[Coll[Byte]].get
  val buyerBytes = parties.slice(0, 33)
  val beneficiaryBytes = parties.slice(33, 66)
  val buyerPk = decodePoint(buyerBytes)
  val beneficiaryPk = decodePoint(beneficiaryBytes)

  val witnesses = SELF.R5[Coll[Byte]].get
  val w1 = decodePoint(witnesses.slice(0, 33))
  val w2 = decodePoint(witnesses.slice(33, 66))
  val w3 = decodePoint(witnesses.slice(66, 99))

  val predHash = SELF.R6[Coll[Byte]].get
  val terms = SELF.R7[Coll[Long]].get
  val maturityHeight = terms(0)
  val minFactorFloor = terms(1)
  val endorseCount = terms(2)
  val billId = SELF.R8[Coll[Byte]].get

  val singleBillInput = INPUTS.filter({ (in: Box) =>
    in.propositionBytes == SELF.propositionBytes
  }).size == 1

  if (action == 0) {
    // Action 0: Atomic On-Chain Factoring / Endorsement (Negotiable Commercial Paper)
    val billOut = OUTPUTS(0)
    val outParties = billOut.R4[Coll[Byte]].get
    val outTerms = billOut.R7[Coll[Long]].get
    val newBeneficiaryBytes = outParties.slice(33, 66)

    val billPreserved =
      singleBillInput &&
      HEIGHT < maturityHeight &&
      billOut.propositionBytes == SELF.propositionBytes &&
      billOut.value >= SELF.value &&
      billOut.tokens == SELF.tokens &&
      outParties.size == 66 &&
      outParties.slice(0, 33) == buyerBytes &&
      newBeneficiaryBytes != beneficiaryBytes &&
      billOut.R5[Coll[Byte]].get == witnesses &&
      billOut.R6[Coll[Byte]].get == predHash &&
      outTerms.size == 3 &&
      outTerms(0) == maturityHeight &&
      outTerms(1) == minFactorFloor &&
      outTerms(2) == endorseCount + 1L &&
      billOut.R8[Coll[Byte]].get == billId

    val floorPaid =
      minFactorFloor <= 0L || (
        OUTPUTS.size >= 2 &&
        OUTPUTS(1).propositionBytes == proveDlog(beneficiaryPk).propBytes &&
        OUTPUTS(1).value >= minFactorFloor
      )

    sigmaProp(billPreserved && floorPaid) && proveDlog(beneficiaryPk)
  } else if (action == 1) {
    // Action 1: Verified Work Settlement via Native Ergo 2-of-3 Sigma Witness Threshold
    val witnessQuorum = atLeast(2, Coll(proveDlog(w1), proveDlog(w2), proveDlog(w3)))
    val maxMinerFee = 2000000L
    val permissionlessP2PKPayout =
      singleBillInput &&
      OUTPUTS(0).propositionBytes == proveDlog(beneficiaryPk).propBytes &&
      OUTPUTS(0).value + maxMinerFee >= SELF.value

    witnessQuorum && (sigmaProp(permissionlessP2PKPayout) || proveDlog(beneficiaryPk))
  } else if (action == 2) {
    // Action 2: Unilateral Buyer Maturity Reclaim (zero trapped funds)
    sigmaProp(HEIGHT >= maturityHeight) && proveDlog(buyerPk)
  } else if (action == 3) {
    // Action 3: Cooperative Early Settlement or Mutual Cancellation
    proveDlog(buyerPk) && proveDlog(beneficiaryPk)
  } else {
    sigmaProp(false)
  }
}
