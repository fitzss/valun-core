{
  // Valun V14 (v2 Ironclad): Bitcoin-Settled Free-Banking Real Bill (Ergo Sigma v6, treeVersion = 3)
  //
  // Hardened against all Operation Ironclad V14 findings:
  //   - T1-01 (Anti-Front-Run Double-Theft): Path 0 factoring/expectedSpk rotation requires BOTH a
  //     mandatory 720-block (~24h) pre-maturity freeze window (`HEIGHT < maturityH - 720L`) AND
  //     debtor co-signature (`proveDlog(debtorPk) && proveDlog(benefPk)`). Unilateral beneficiary
  //     front-running of in-flight Bitcoin payments is mathematically impossible.
  //   - T1-02 (Anti-Collateral-Burn): `decodePoint(debtorPkBytes)` and `decodePoint(benefPkBytes)`
  //     are evaluated LAZILY ONLY inside Path 0 and Path 3 (NEVER top-level before Path 1 / Path 2!),
  //     AND Path 0 validates `val nextBenefPk = decodePoint(nParties.slice(33, 66))` plus
  //     `blake2b256(proveDlog(nextBenefPk).propBytes) == nHashes.slice(32, 64)` on-chain!
  //   - T2-01 (Anti-Multi-Bill BTC Replay): Path 1 requires a mandatory per-bill OP_RETURN output
  //     (`0x6a || 0x20 || blake2b256(SELF.id ++ workPredHash)`) inside the exact same Merkle-proven
  //     Bitcoin transaction (`sats == 0L`), making both multi-bill replay and unrelated historical
  //     payment replay cryptographically impossible!
  //   - T2-02 Compatibility: Accepts both 96B (v1 live canary) and 108B (v2 cross-epoch authenticated)
  //     BitcoinHeaderRelay AvlTree records (hash32 || Merkle root32 || cumulative work32
  //     followed in v2 by time, nBits and epoch start). Relay R7 authenticates tip work.
  //
  // Box Layout:
  //   tokens : Any collateral tokens (rsBTC, USE, SigUSD, etc.) — conserved 100% identically!
  //   value  : Collateral ERG (or >= 0.003 ERG self-funded fee buffer for 0.000 ERG agent claims)
  //   R4     : Coll[Byte] (22..67B) — expectedBtcSpk (current beneficiary's native BTC scriptPubKey)
  //   R5     : Coll[Long] (5)       — [minSats, minConfs, minBtcHeight, maturityErgoHeight, endorsementCount]
  //   R6     : Coll[Byte] (66B)     — debtorBankPk33 || beneficiaryPk33
  //   R7     : Coll[Byte] (64B)     — debtorPropHash32 || beneficiaryPropHash32
  //   R8     : Coll[Byte] (32B)     — relayNftId32 (pins the live BitcoinHeaderRelay singleton NFT)
  //   R9     : Coll[Byte] (32B)     — workPredicateHash32 (immutable EXEC.X86.V1 / real-bill spec commitment)
  //
  // Context Variables:
  //   #0: Coll[Byte] — strippedTx (Path 1 SPV settlement)
  //   #1: Coll[Byte] — txSibs (Path 1 Merkle siblings, 32B * depth)
  //   #2: Coll[Byte] — cbPacked (Path 1 u16be(cbLen) || strippedCoinbase || cbSibs, CVE-2017-12842)
  //   #3: Coll[Byte] — metaAndAvl (be64(btcHeight) || be64(txIndex) || be64(targetVout) || avlLookupProof)
  //   #4: Byte       — action (0=factor_endorse, 1=btc_spv_settle_0B, 2=zero_erg_default_claim_0B, 3=coop_clear_release)

  val minerFeePropBytes = fromBase16(
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
  )
  val maxClaimFee    = 2000000L
  val freezeBlocks   = 720L

  val isFirstInput = INPUTS(0).id == SELF.id
  val action       = getVar[Byte](4).getOrElse((-1).toByte)

  val expectedSpk  = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val terms        = SELF.R5[Coll[Long]].getOrElse(Coll[Long]())
  val parties      = SELF.R6[Coll[Byte]].getOrElse(Coll[Byte]())
  val propHashes   = SELF.R7[Coll[Byte]].getOrElse(Coll[Byte]())
  val relayNftId   = SELF.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val workPredHash = SELF.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  val minSats      = terms.getOrElse(0, 0L)
  val minConfs     = terms.getOrElse(1, 0L)
  val minBtcHeight = terms.getOrElse(2, 0L)
  val maturityH    = terms.getOrElse(3, 0L)
  val endorseCnt   = terms.getOrElse(4, 0L)

  val shapesOk =
    isFirstInput &&
    expectedSpk.size >= 22 &&
    expectedSpk.size <= 67 &&
    terms.size == 5 &&
    minSats > 0L &&
    minConfs >= 1L &&
    minBtcHeight >= 0L &&
    maturityH > freezeBlocks &&
    endorseCnt >= 0L &&
    parties.size == 66 &&
    propHashes.size == 64 &&
    relayNftId.size == 32 &&
    workPredHash.size == 32 &&
    OUTPUTS.size >= 1

  if (!shapesOk) {
    sigmaProp(false)
  } else {
    val debtorPkBytes     = parties.slice(0, 33)
    val benefPkBytes      = parties.slice(33, 66)
    val debtorPropHash    = propHashes.slice(0, 32)
    val benefPropHash     = propHashes.slice(32, 64)

    val out0 = OUTPUTS(0)
    val out1 = OUTPUTS.getOrElse(1, out0)

    // Self-funded canonical miner fee (allows 0.000 ERG AI agent wallets to settle or claim gaslessly!)
    val selfFundedFeeOk =
      OUTPUTS.size == 2 &&
      out1.propositionBytes == minerFeePropBytes &&
      out1.tokens.size == 0 &&
      out1.value > 0L &&
      out1.value <= maxClaimFee &&
      out0.value >= SELF.value - out1.value &&
      out0.value >= 1000000L

    val valueConservedOk = (out0.value >= SELF.value) || selfFundedFeeOk
    val tokensConserved  = out0.tokens == SELF.tokens

    if (action == 0.toByte) {
      // Path 0: Hardened Atomic Commercial Paper Factoring / Endorsement (T1-01 + T1-02)
      // Requires BOTH freeze window (`HEIGHT < maturityH - 720L`) AND debtor + beneficiary co-signature,
      // AND validates `decodePoint(nextBenefPk)` + `nextBenefPropHash` on-chain!
      val nSpk      = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      val nTerms    = out0.R5[Coll[Long]].getOrElse(Coll[Long]())
      val nParties  = out0.R6[Coll[Byte]].getOrElse(Coll[Byte]())
      val nHashes   = out0.R7[Coll[Byte]].getOrElse(Coll[Byte]())
      val nRelay    = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
      val nWorkPred = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

      val nbPrefix = nParties.getOrElse(33, 0.toByte)
      val shapesFactorOk =
        HEIGHT.toLong < maturityH - freezeBlocks &&
        out0.propositionBytes == SELF.propositionBytes &&
        tokensConserved &&
        out0.value >= SELF.value &&
        nSpk.size >= 22 &&
        nSpk.size <= 67 &&
        nTerms == Coll(minSats, minConfs, minBtcHeight, maturityH, endorseCnt + 1L) &&
        nParties.size == 66 &&
        nParties.slice(0, 33) == debtorPkBytes &&
        nParties.slice(33, 66) != benefPkBytes &&
        (nbPrefix == 2.toByte || nbPrefix == 3.toByte) &&
        nHashes.size == 64 &&
        nHashes.slice(0, 32) == debtorPropHash &&
        nRelay == relayNftId &&
        nWorkPred == workPredHash

      val runPath0           = action == 0.toByte && shapesFactorOk
      val safeDebtorPkBytes  = if (runPath0) debtorPkBytes else groupGenerator.getEncoded
      val safeBenefPkBytes0  = if (runPath0) benefPkBytes else groupGenerator.getEncoded
      val safeNextBenefBytes = if (runPath0) nParties.slice(33, 66) else groupGenerator.getEncoded
      val debtorPk           = decodePoint(safeDebtorPkBytes)
      val benefPk0           = decodePoint(safeBenefPkBytes0)
      val nextBenefPk        = decodePoint(safeNextBenefBytes)
      val nextHashOk         = blake2b256(fromBase16("0008cd") ++ nextBenefPk.getEncoded) == nHashes.slice(32, 64)
      sigmaProp(runPath0 && nextHashOk) && proveDlog(benefPk0) && proveDlog(debtorPk)
    } else if (action == 2.toByte) {
      // Path 2: 0.000 ERG Gasless Default Collateral Seizure (0 B signature proof; zero decodePoint!)
      val defaultClaimOk =
        HEIGHT.toLong >= maturityH &&
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == benefPropHash

      sigmaProp(defaultClaimOk)
    } else if (action == 3.toByte) {
      // Path 3: Off-Chain Multilateral Clearing / Cooperative Early Collateral Release
      val coopReleaseOk =
        action == 3.toByte &&
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == debtorPropHash

      val safeBenefPkBytes3 = if (coopReleaseOk) benefPkBytes else groupGenerator.getEncoded
      val benefPk3          = decodePoint(safeBenefPkBytes3)
      sigmaProp(coopReleaseOk) && proveDlog(benefPk3)
    } else if (action == 1.toByte) {
      // Path 1: Trustless Native Bitcoin Mainnet SPV Settlement with Per-Bill OP_RETURN Anti-Replay (T2-01!)
      // Zero decodePoint() calls on Path 1 -> immune to malformed pubkey bricking (T1-02)!
      val toDebtorOk =
        HEIGHT.toLong < maturityH &&
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == debtorPropHash &&
        CONTEXT.dataInputs.size > 0

      val spvOk = if (action == 1.toByte && toDebtorOk) {
        val relay = CONTEXT.dataInputs(0)
        val relayAuth =
          relay.tokens.size > 0 &&
          relay.tokens(0)._1 == relayNftId &&
          relay.tokens(0)._2 == 1L &&
          relay.R8[AvlTree].isDefined

        if (relayAuth) {
          val relayMeta   = relay.R5[Coll[Long]].getOrElse(Coll[Long]())
          val headersTree = relay.R8[AvlTree].get
          val strippedTx  = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
          val txSibs      = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
          val cbPacked    = getVar[Coll[Byte]](2).getOrElse(Coll[Byte]())
          val metaAndAvl  = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())

          val spvShapesOk =
            relayMeta.size == 3 &&
            strippedTx.size >= 10 &&
            strippedTx.size != 64 &&
            txSibs.size % 32 == 0 &&
            cbPacked.size >= 44 &&
            metaAndAvl.size > 24

          if (spvShapesOk) {
            val tipHeight  = relayMeta.getOrElse(0, 0L)
            // The optimizer may hoist fixed-width reads across action branches.
            val safeMeta = if (metaAndAvl.size >= 24) metaAndAvl else SELF.id
            val btcHeight  = byteArrayToLong(safeMeta.slice(0, 8))
            val txIndex    = byteArrayToLong(safeMeta.slice(8, 16))
            val targetVout = byteArrayToLong(safeMeta.slice(16, 24))
            val avlProof   = metaAndAvl.slice(24, metaAndAvl.size)

            // The payment block counts as confirmation one. Compare differences to
            // avoid overflowing either the confirmation count or signed 256-bit work.
            val confsOk =
              txIndex >= 1L &&
              btcHeight >= minBtcHeight &&
              tipHeight >= btcHeight &&
              tipHeight - btcHeight >= minConfs - 1L

            if (confsOk) {
              val hdrValOpt = headersTree.get(longToByteArray(btcHeight + 1L), avlProof)
              if (hdrValOpt.isDefined && (hdrValOpt.get.size == 96 || hdrValOpt.get.size == 108)) {
                val expectedRoot = hdrValOpt.get.slice(32, 64)
                val blockWork = byteArrayToBigInt(hdrValOpt.get.slice(64, 96))
                val tipWork = relay.R7[BigInt].getOrElse(0.toBigInt)
                // Fixed bill policy across retargets. Easier blocks may take longer
                // to accumulate 2^78 work units per required successor.
                val workFloor = byteArrayToBigInt(fromBase16("40000000000000000000"))
                val workOk =
                  blockWork > 0.toBigInt && tipWork > 0.toBigInt &&
                  (if (tipHeight == btcHeight) tipWork == blockWork else tipWork > blockWork) &&
                  tipWork - blockWork >= (minConfs - 1L).toBigInt * workFloor
                // Preserve legacy destinations. OP_1 must be a direct push of 32 bytes.
                val spkOk = expectedSpk(0) != 81.toByte ||
                  (expectedSpk.size == 34 && expectedSpk(1) == 32.toByte)
                val cbLen = byteArrayToBigInt(Coll(0.toByte) ++ cbPacked.slice(0, 2)).toInt

                if (workOk && spkOk && 2 + cbLen <= cbPacked.size) {
                  val cbBytes = cbPacked.slice(2, 2 + cbLen)
                  val cbSibs  = cbPacked.slice(2 + cbLen, cbPacked.size)
                  val depth   = txSibs.size / 32

                  // CVE-2017-12842 5-predicate paired coinbase proof at identical Merkle depth
                  val cbValid =
                    if (cbBytes.size >= 42 && cbBytes.size != 64 && cbSibs.size == txSibs.size && depth >= 1 && depth <= 16) {
                      cbBytes.getOrElse(4, 0.toByte) == 1.toByte &&
                      cbBytes.slice(5, 37).forall({ (b: Byte) => b == 0.toByte }) &&
                      cbBytes.slice(37, 41).forall({ (b: Byte) => b == -1.toByte })
                    } else false

                  if (cbValid) {
                    // Apply the same indexed double-SHA256 proof to both leaves.
                    val slots = fromBase16("000102030405060708090a0b0c0d0e0f").indices
                    val levels = slots.slice(0, depth)
                    val merkleOk = Coll(false, true).forall({ (payment: Boolean) =>
                      val leaf = if (payment) strippedTx else cbBytes
                      val siblings = if (payment) txSibs else cbSibs
                      val index = if (payment) txIndex else 0L
                      val root = levels.fold((sha256(sha256(leaf)), index), { (st: (Coll[Byte], Long), lvl: Int) =>
                        val sib = siblings.slice(lvl * 32, lvl * 32 + 32)
                        val pair = if (st._2 % 2L == 1L) sib ++ st._1 else st._1 ++ sib
                        (sha256(sha256(pair)), st._2 / 2L)
                      })
                      root._1 == expectedRoot && root._2 == 0L
                    })

                    if (merkleOk) {
                      // T2-01: Unique per-bill OP_RETURN tag (0x6a || 0x20 || blake2b256(SELF.id ++ workPredHash))
                      val expectedOpRet = Coll(106.toByte, 32.toByte) ++ blake2b256(SELF.id ++ workPredHash)
                      // Parse a canonical CompactSize script at offset p. Offsets only
                      // advance. A missing or invalid length runs past the transaction.
                      val end = strippedTx.size
                      val script = { (p: Int) =>
                        val tag = strippedTx.getOrElse(p, (-1).toByte)
                        val wide = tag == (-3).toByte
                        val start = if (wide) p + 3 else p + 1
                        val len = if (wide && start <= end) {
                          val n = byteArrayToBigInt(Coll(0.toByte,
                            strippedTx.getOrElse(p + 2, 0.toByte), strippedTx.getOrElse(p + 1, 0.toByte))).toInt
                          if (n >= 253) n else end
                        } else if (tag >= 0) tag.toInt else if (tag < -3) 256 + tag.toInt else end
                        (start, start + len)
                      }
                      // Counts are one-byte values in 1..16 and 2..16. Reject the
                      // SegWit marker here. The proof must supply the stripped tx.
                      val inputs = strippedTx.getOrElse(4, 0.toByte).toInt
                      val pos = slots.slice(0, inputs).fold(5, { (off: Int, idx: Int) =>
                        script(off + 36)._2 + 4
                      })
                      val outputs = strippedTx.getOrElse(pos, 0.toByte).toInt
                      if (inputs >= 1 && inputs <= 16 && outputs >= 2 && outputs <= 16 &&
                          targetVout >= 0L && targetVout < outputs.toLong) {
                        // Keep payment and tag matches independent. Count every OP_RETURN.
                        val parsed = slots.slice(0, outputs).fold(((pos + 1, 0), (false, false)), {
                          (st: ((Int, Int), (Boolean, Boolean)), idx: Int) =>
                          val off = st._1._1
                          val bounds = script(off + 8)
                          val next = bounds._2
                          if (next <= end) {
                            // Fixed-width reads stay total even if the optimizer
                            // hoists them past a failed bounds or action guard.
                            val sats = byteArrayToLong(slots.slice(0, 8).map({ (j: Int) =>
                              strippedTx.getOrElse(off + 7 - j, 0.toByte)
                            }))
                            val spk = strippedTx.slice(bounds._1, next)
                            val count = st._1._2 + (if (spk.getOrElse(0, 0.toByte) == 106.toByte) 1 else 0)
                            val paid = st._2._1 || (idx.toLong == targetVout && sats >= minSats && spk == expectedSpk)
                            val tagged = st._2._2 || (sats == 0L && spk == expectedOpRet)
                            val valid = sats >= 0L && sats <= 2100000000000000L
                            ((if (valid) next else end, count), (paid, tagged))
                          } else ((end, 0), (false, false))
                        })
                        parsed._1._1 + 4 == end && parsed._1._2 == 1 && parsed._2._1 && parsed._2._2
                      } else false
                    } else false
                  } else false
                } else false
              } else false
            } else false
          } else false
        } else false
      } else false

      sigmaProp(spvOk)
    } else {
      sigmaProp(false)
    }
  }
}
