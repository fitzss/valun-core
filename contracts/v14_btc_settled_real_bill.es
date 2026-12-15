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
            val safeMeta   = if (metaAndAvl.size >= 24) metaAndAvl else longToByteArray(0L) ++ longToByteArray(0L) ++ longToByteArray(0L)
            val btcHeight  = byteArrayToLong(safeMeta.slice(0, 8))
            val txIndex    = byteArrayToLong(safeMeta.slice(8, 16))
            val targetVout = byteArrayToLong(safeMeta.slice(16, 24))
            val avlProof   = if (metaAndAvl.size > 24) metaAndAvl.slice(24, metaAndAvl.size) else Coll[Byte]()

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
                val bCb0         = cbPacked.getOrElse(0, 0.toByte)
                val bCb1         = cbPacked.getOrElse(1, 0.toByte)
                val c0           = if (bCb0 < 0) bCb0.toInt + 256 else bCb0.toInt
                val c1           = if (bCb1 < 0) bCb1.toInt + 256 else bCb1.toInt
                val cbLen        = c0 * 256 + c1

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
                    val levels = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
                    val cbRoot = levels.fold(sha256(sha256(cbBytes)), { (cur: Coll[Byte], lvl: Int) =>
                      if (lvl < depth) {
                        val sib = cbSibs.slice(lvl * 32, (lvl + 1) * 32)
                        sha256(sha256(cur ++ sib))
                      } else cur
                    })

                    val txFold = levels.fold((sha256(sha256(strippedTx)), txIndex), { (st: (Coll[Byte], Long), lvl: Int) =>
                      if (lvl < depth) {
                        val sib     = txSibs.slice(lvl * 32, (lvl + 1) * 32)
                        val isRight = (st._2 % 2L) == 1L
                        val nextH   = if (isRight) sha256(sha256(sib ++ st._1)) else sha256(sha256(st._1 ++ sib))
                        (nextH, st._2 / 2L)
                      } else st
                    })

                    val merkleOk = (cbRoot == expectedRoot) && (txFold._1 == expectedRoot) && (txFold._2 == 0L)

                    if (merkleOk) {
                      // T2-01: Unique per-bill OP_RETURN tag (0x6a || 0x20 || blake2b256(SELF.id ++ workPredHash))
                      val expectedOpRet = Coll(106.toByte, 32.toByte) ++ blake2b256(SELF.id ++ workPredHash)
                      val slots16       = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15)
                      val inCntByte     = strippedTx.getOrElse(4, 0.toByte)
                      val inCntRaw      = if (strippedTx.size >= 5) {
                        if (inCntByte < 0) inCntByte.toInt + 256 else inCntByte.toInt
                      } else 0
                      val inCntOk = inCntRaw >= 1 && inCntRaw <= 16

                      val afterInputs = if (inCntOk) {
                        slots16.fold((true, 5), { (st: (Boolean, Int), idx: Int) =>
                          if (!st._1 || idx >= inCntRaw) st
                          else {
                            val off = st._2
                            if (off + 37 > strippedTx.size) (false, off)
                            else {
                              val tb  = strippedTx.getOrElse(off + 36, 0.toByte)
                              val tag = if (tb < 0) tb.toInt + 256 else tb.toInt
                              val lenParse = if (tag < 253) {
                                (true, (tag, 1))
                              } else if (tag == 253 && off + 39 <= strippedTx.size) {
                                val lb = strippedTx.getOrElse(off + 37, 0.toByte)
                                val hb = strippedTx.getOrElse(off + 38, 0.toByte)
                                val lo = if (lb < 0) lb.toInt + 256 else lb.toInt
                                val hi = if (hb < 0) hb.toInt + 256 else hb.toInt
                                val v  = lo + hi * 256
                                (v >= 253, (v, 3))
                              } else {
                                (false, (0, 0))
                              }
                              val nextOff = off + 36 + lenParse._2._2 + lenParse._2._1 + 4
                              (lenParse._1 && nextOff <= strippedTx.size, nextOff)
                            }
                          }
                        })
                      } else (false, 0)

                      if (afterInputs._1 && afterInputs._2 + 1 <= strippedTx.size) {
                        val outCntOff  = afterInputs._2
                        val outCntByte = strippedTx.getOrElse(outCntOff, 0.toByte)
                        val outCntRaw  = if (outCntByte < 0) outCntByte.toInt + 256 else outCntByte.toInt
                        val outCntOk   = outCntRaw >= 2 && outCntRaw <= 16 && targetVout >= 0L && targetVout < outCntRaw.toLong

                        if (outCntOk) {
                          // T2-01 (v0.9.4): Count EVERY OP_RETURN (0x6a) output in the BTC TX and enforce
                          // `opRetCount == 1` alongside `matchedTag == true` so ONE BTC TX can NEVER commit
                          // to 2..15 V14 bills via multiple OP_RETURN outputs!
                          val afterOutputs = slots16.fold(((true, outCntOff + 1), ((false, false), 0)), { (st: ((Boolean, Int), ((Boolean, Boolean), Int)), idx: Int) =>
                            if (!st._1._1 || idx >= outCntRaw) st
                            else {
                              val off = st._1._2
                              if (off + 9 > strippedTx.size) ((false, off), ((false, false), 0))
                              else {
                                val b7 = strippedTx.getOrElse(off + 7, 0.toByte)
                                val b6 = strippedTx.getOrElse(off + 6, 0.toByte)
                                val b5 = strippedTx.getOrElse(off + 5, 0.toByte)
                                val b4 = strippedTx.getOrElse(off + 4, 0.toByte)
                                val b3 = strippedTx.getOrElse(off + 3, 0.toByte)
                                val b2 = strippedTx.getOrElse(off + 2, 0.toByte)
                                val b1 = strippedTx.getOrElse(off + 1, 0.toByte)
                                val b0 = strippedTx.getOrElse(off, 0.toByte)
                                val s7 = if (b7 < 0) b7.toLong + 256L else b7.toLong
                                val s6 = if (b6 < 0) b6.toLong + 256L else b6.toLong
                                val s5 = if (b5 < 0) b5.toLong + 256L else b5.toLong
                                val s4 = if (b4 < 0) b4.toLong + 256L else b4.toLong
                                val s3 = if (b3 < 0) b3.toLong + 256L else b3.toLong
                                val s2 = if (b2 < 0) b2.toLong + 256L else b2.toLong
                                val s1 = if (b1 < 0) b1.toLong + 256L else b1.toLong
                                val s0 = if (b0 < 0) b0.toLong + 256L else b0.toLong
                                val sats =
                                  s0 + s1 * 256L + s2 * 65536L + s3 * 16777216L +
                                  s4 * 4294967296L + s5 * 1099511627776L + s6 * 281474976710656L

                                val tb  = strippedTx.getOrElse(off + 8, 0.toByte)
                                val tag = if (tb < 0) tb.toInt + 256 else tb.toInt
                                val spkParse = if (tag < 253) {
                                  (true, (tag, 1))
                                } else if (tag == 253 && off + 11 <= strippedTx.size) {
                                  val lb = strippedTx.getOrElse(off + 9, 0.toByte)
                                  val hb = strippedTx.getOrElse(off + 10, 0.toByte)
                                  val lo = if (lb < 0) lb.toInt + 256 else lb.toInt
                                  val hi = if (hb < 0) hb.toInt + 256 else hb.toInt
                                  val v  = lo + hi * 256
                                  (v >= 253, (v, 3))
                                } else {
                                  (false, (0, 0))
                                }
                                val spkStart = off + 8 + spkParse._2._2
                                val nextOff  = spkStart + spkParse._2._1
                                val boundsOk = spkParse._1 && s7 == 0L && sats <= 2100000000000000L && nextOff <= strippedTx.size
                                val outSpk   = if (boundsOk) strippedTx.slice(spkStart, nextOff) else Coll[Byte]()
                                val matchedPay =
                                  if (boundsOk && idx.toLong == targetVout) {
                                    sats >= minSats && outSpk == expectedSpk
                                  } else st._2._1._1
                                val matchedTag =
                                  if (boundsOk && sats == 0L && outSpk == expectedOpRet) true
                                  else st._2._1._2
                                val isOpRet = boundsOk && outSpk.size >= 1 && outSpk.getOrElse(0, 0.toByte) == 106.toByte
                                val nextOpRetCnt = if (isOpRet) st._2._2 + 1 else st._2._2
                                ((boundsOk, nextOff), ((matchedPay, matchedTag), nextOpRetCnt))
                              }
                            }
                          })
                          afterOutputs._1._1 && afterOutputs._2._1._1 && afterOutputs._2._1._2 && afterOutputs._2._2 == 1 && (afterOutputs._1._2 + 4 == strippedTx.size)
                        } else false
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
