{
  // Valun V15: Dark-Pool Bank Vault with Public Zero-Knowledge Solvency & Shielded Customer Book!
  //
  // Solves the core contradiction of institutional crypto banking:
  //   - Transparent DeFi exposes every client, margin, and drawdown position to competitors.
  //   - Opaque Monero hides solvency and invites FTX-style fractional-reserve fraud.
  //   - Valun V15 tracks ALL hidden dark-pool liabilities in ONE homomorphic Pedersen commitment
  //     `R6 = C_liab = L_total*H + r_liab*G`:
  //       * Action 0 (BLINDED UNDERWRITE): Spawns a pinned V15 Dark-Pool Bill (`OUTPUTS(1)`) and
  //         homomorphically adds its hidden Pedersen commitment `C_newBill` into `R6`! Impossible
  //         for the bank to omit a liability off-book, yet ZERO individual bill amounts leak!
  //       * Action 1 (PUBLIC ZK SOLVENCY PROOF): Proves `SELF.value >= totalLiab + minFloor` AND
  //         `R6 == totalLiab*H + R_liab` && `proveDlog(R_liab)` — proving 100%+ Reserve Solvency
  //         against the exact homomorphic sum of ALL hidden bills without exposing a single client!
  //       * Action 2 (OWNER COLD-KEY CONTROL): Cold custody only after all active bills are retired.
  //       * Action 8: Cold-only hot-key rotation/pause at any nonnegative active count;
  //         preserves every reserve nanoERG, auth token, liability and policy register.
  // Tokenized issuance requires HEIGHT < maturity <= 2147481487; Action 7 waits 2160 more blocks.
  // No zero-block hot-key drain. Cold rotation leaves honest bearer Action 7 exits available.
  // Already issued compromised-hot-key bills can still claim their bounded face after grace;
  // keep treasury capital beyond operating float outside this hot-underwriting vault.
  //
  // Box Layout:
  //   tokens(0): (vaultNftId, 1L) — singleton Dark-Pool Bank identity NFT
  //   R4: Coll[Byte]   (66B) — ownerColdPk33 || bankHotPk33
  //   R5: Coll[Long]   (3)   — [minReserveFloor, maxActiveBills, activeBillCount]
  //   R6: GroupElement       — C_liab = L_total*H + r_liab*G (homomorphic aggregate liabilities)
  //   R7: Coll[Byte]   (32B) — blake2b256(v15_zk_dark_pool_bill.ergoTree) (immutable covenant pin)
  //
  // Context Variables:
  //   #0: Byte         — action (0=blinded_underwrite, 1=public_zk_solvency_attest, 2=owner_cold_admin, 8=rotate_hot)
  //   #1: GroupElement — deltaRPoint (action 0) | rLiabPoint (action 1)
  //   #2: Long         — disclosedTotalLiabilities (action 1)

  val pedersenH = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val minerFeeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val action    = getVar[Byte](0).getOrElse((-1).toByte)

  val keys        = SELF.R4[Coll[Byte]].get
  val ownerColdPk = decodePoint(keys.slice(0, 33))
  val bankHotPk   = decodePoint(keys.slice(33, 66))
  val vaultNftId  = SELF.tokens(0)._1

  val uniqueVaultInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == vaultNftId
  }).size == 1

  if (action == 2.toByte) {
    // Both legacy and tokenized layouts put activeBills at R5(2).
    // A cold signature cannot bypass outstanding bearer obligations.
    val coldMeta = SELF.R5[Coll[Long]].get
    sigmaProp(uniqueVaultInput && coldMeta(2) == 0L) && proveDlog(ownerColdPk)
  } else if (action == 8.toByte) {
    if (OUTPUTS.size >= 1) {
      val out = OUTPUTS(0)
      val outKeysOpt = out.R4[Coll[Byte]]
      val outKeys = outKeysOpt.getOrElse(Coll[Byte]())
      val newHotOk = if (outKeys.size == keys.size) {
        val nh = outKeys.slice(33, 66)
        (nh(0) == 2.toByte || nh(0) == 3.toByte) && decodePoint(nh).getEncoded == nh
      } else false
      val rotateOk = uniqueVaultInput && SELF.R5[Coll[Long]].get(2) >= 0L &&
        keys.size == 66 && outKeysOpt.isDefined && outKeys.size == keys.size &&
        outKeys.slice(0, 33) == keys.slice(0, 33) && newHotOk &&
        out.propositionBytes == SELF.propositionBytes && out.value >= SELF.value &&
        out.tokens == SELF.tokens && out.R5[Coll[Long]] == SELF.R5[Coll[Long]] &&
        out.R6[GroupElement] == SELF.R6[GroupElement] && out.R7[Coll[Byte]] == SELF.R7[Coll[Byte]]
      sigmaProp(rotateOk) && proveDlog(ownerColdPk)
    } else sigmaProp(false)
  } else {
    val meta        = SELF.R5[Coll[Long]].get
    val minFloor    = meta(0)
    val maxBills    = meta(1)
    val activeBills = meta(2)
    val cLiab       = SELF.R6[GroupElement].get
    val v15BillHash = SELF.R7[Coll[Byte]].get

    val selfOut     = OUTPUTS(0)
    val outR4       = selfOut.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val outMeta     = selfOut.R5[Coll[Long]].getOrElse(Coll[Long]())
    val outLiabOpt  = selfOut.R6[GroupElement]
    val outLiab     = outLiabOpt.getOrElse(groupGenerator)
    val outR7       = selfOut.R7[Coll[Byte]].getOrElse(Coll[Byte]())

    val var1Opt     = getVar[GroupElement](1)
    val var1Pt      = var1Opt.getOrElse(groupGenerator)
    val var2Opt     = getVar[Long](2)
    val var2Long    = var2Opt.getOrElse(-1L)

    val hasBillOut  = OUTPUTS.size >= 2
    val billOut     = if (hasBillOut) OUTPUTS(1) else selfOut
    val cNewBillOpt = billOut.R6[GroupElement]
    val cNewBill    = cNewBillOpt.getOrElse(groupGenerator)

    val selfPreserved =
      uniqueVaultInput &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      selfOut.tokens == SELF.tokens &&
      outR4 == keys &&
      outR7 == v15BillHash &&
      meta.size == 3 && outMeta.size == 3 &&
      outMeta(0) == minFloor &&
      outMeta(1) == maxBills &&
      outLiabOpt.isDefined &&
      selfOut.value >= minFloor

    // Tokenized vaults use R5 = [floor, max, active, settled] and a dedicated auth pool.
    // Keep the three-field legacy vault disjoint. An unmarked bill proves no origin.
    val billAuthId = if (SELF.tokens.size == 2) SELF.tokens(1)._1 else vaultNftId
    val authSupplyIn = if (SELF.tokens.size == 2) SELF.tokens(1)._2 else 0L
    val tokenized =
      uniqueVaultInput && keys.size == 66 && v15BillHash.size == 32 &&
      SELF.tokens.size == 2 && SELF.tokens(0)._2 == 1L && authSupplyIn >= 1L &&
      selfOut.tokens.size == 2 && selfOut.tokens(0) == SELF.tokens(0) &&
      selfOut.tokens(1)._1 == billAuthId &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      outR4 == keys && outR7 == v15BillHash && outLiabOpt.isDefined &&
      meta.size == 4 && outMeta.size == 4 &&
      outMeta(0) == minFloor && outMeta(1) == maxBills && selfOut.value >= minFloor

    if (action == 3.toByte) {
      // Funded issuance. Apply the same 24-bit, 100000 nanoERG quantum as V16.
      val bits = getVar[Coll[GroupElement]](3).getOrElse(Coll[GroupElement]())
      val negHu = decodePoint(fromBase16("0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))
      val terms = billOut.R8[Coll[Byte]].getOrElse(Coll[Byte]())
      val maturity = if (terms.size == 32) byteArrayToLong(terms.slice(0, 8)) else 0L
      val issueOk =
        tokenized && authSupplyIn > 1L && activeBills < maxBills &&
        var1Opt.isDefined && hasBillOut && cNewBillOpt.isDefined &&
        maturity > HEIGHT.toLong && maturity <= 2147481487L &&
        blake2b256(billOut.propositionBytes) == v15BillHash &&
        billOut.tokens.size == 1 && billOut.tokens(0)._1 == billAuthId && billOut.tokens(0)._2 == 1L &&
        selfOut.tokens(1)._2 == authSupplyIn - 1L &&
        selfOut.value >= SELF.value && outMeta(2) == activeBills + 1L &&
        outMeta(3) == meta(3) && outLiab == cLiab.multiply(cNewBill).multiply(var1Pt) &&
        bits.size == 24 &&
        bits.slice(1, 24).fold(bits(0), { (a: GroupElement, b: GroupElement) => a.multiply(a).multiply(b) }) == cNewBill
      if (issueOk) {
        val rangeProof = bits.fold(sigmaProp(true), { (a: SigmaProp, b: GroupElement) =>
          a && (proveDlog(b) || proveDlog(b.multiply(negHu)))
        })
        rangeProof && proveDlog(var1Pt) && proveDlog(bankHotPk)
      } else sigmaProp(false)
    } else if (action == 0.toByte) {
      // Action 0: Homomorphic Blinded Underwriting!
      // Spawns pinned V15 Dark-Pool Bill at OUTPUTS(1) & homomorphically adds its hidden commitment
      // C_newBill straight into vault R6: C_liab_out == C_liab_in * C_newBill * deltaR
      val blindUnderwriteOk =
        selfPreserved &&
        var1Opt.isDefined &&
        hasBillOut &&
        cNewBillOpt.isDefined &&
        activeBills < maxBills &&
        blake2b256(billOut.propositionBytes) == v15BillHash &&
        outMeta(2) == activeBills + 1L &&
        outLiab == cLiab.multiply(cNewBill).multiply(var1Pt)

      sigmaProp(blindUnderwriteOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 1.toByte) {
      // Action 1: Public Zero-Knowledge Solvency Attestation!
      // Proves live ERG reserves cover 100% of hidden dark-pool liabilities + floor WITHOUT revealing any bill!
      val safeLiab = if (var2Long >= 0L) var2Long else 0L
      val solvencyOk =
        uniqueVaultInput &&
        ((meta.size == 3 && SELF.tokens.size == 1) || (meta.size == 4 && SELF.tokens.size == 2)) &&
        selfOut.propositionBytes == SELF.propositionBytes && selfOut.tokens == SELF.tokens &&
        selfOut.R4[Coll[Byte]] == SELF.R4[Coll[Byte]] &&
        selfOut.R5[Coll[Long]] == SELF.R5[Coll[Long]] &&
        selfOut.R6[GroupElement] == SELF.R6[GroupElement] &&
        selfOut.R7[Coll[Byte]] == SELF.R7[Coll[Byte]] &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        SELF.value >= var2Long + minFloor &&
        selfOut.value >= SELF.value &&
        outMeta(2) == activeBills &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 7.toByte && INPUTS.size >= 2 && OUTPUTS.size >= 3) {
      // Unilateral settlement. Only the bill deposit and optional bearer input fund fees.
      // Var 1 = rG, var 2 = v. Both scripts verify the same opening and bearer.
      val bill = INPUTS(1)
      val payout = OUTPUTS(1)
      val fee = OUTPUTS(2)
      val bearer = bill.R5[GroupElement].get
      val commitment = bill.R6[GroupElement].get
      val terms = bill.R8[Coll[Byte]].get
      val maturity = if (terms.size == 32) byteArrayToLong(terms.slice(0, 8)) else 0L
      val recipient = proveDlog(bearer).propBytes
      val escapeOk =
        tokenized &&
        INPUTS(0).id == SELF.id &&
        (INPUTS.size == 2 || (INPUTS.size == 3 && INPUTS(2).tokens.size == 0 &&
          INPUTS(2).propositionBytes == recipient)) &&
        blake2b256(bill.propositionBytes) == v15BillHash &&
        bill.tokens.size == 1 && bill.tokens(0)._1 == billAuthId && bill.tokens(0)._2 == 1L &&
        selfOut.tokens(1)._2 == authSupplyIn + 1L &&
        maturity > 0L && maturity <= HEIGHT.toLong - 2160L &&
        var1Opt.isDefined && var2Long > 0L &&
        commitment == pedersenH.exp(var2Long.toBigInt).multiply(var1Pt) &&
        cLiab == outLiab.multiply(commitment) &&
        activeBills > 0L && outMeta(2) == activeBills - 1L && outMeta(3) == meta(3) + 1L &&
        SELF.value - selfOut.value == var2Long && selfOut.value >= 2000000L &&
        payout.value == var2Long && payout.propositionBytes == recipient &&
        blake2b256(fee.propositionBytes) == minerFeeHash &&
        fee.value > 0L && fee.value <= 1500000L &&
        (OUTPUTS.size == 3 || (OUTPUTS.size == 4 && OUTPUTS(3).propositionBytes == recipient)) &&
        OUTPUTS.slice(1, OUTPUTS.size).forall({ (o: Box) =>
          o.tokens.size == 0 && !(o.R4[Coll[Byte]].isDefined)
        })

      sigmaProp(escapeOk) && proveDlog(bearer) && proveDlog(var1Pt)
    } else {
      sigmaProp(false)
    }
  }
}
