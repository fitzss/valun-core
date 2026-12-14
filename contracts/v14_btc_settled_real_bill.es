{
  // Valun V14: Bitcoin-Settled Free-Banking Real Bill (Ergo Sigma v6, treeVersion = 3)
  //
  // Completes Hal Finney's 2010 "Bitcoin-Backed Free Banking" & Chepurnoy's Pillar 4 directly on top
  // of Pillars 1-3: negotiable on-chain commercial paper backed by Ergo collateral (ERG / rsBTC /
  // unfreezable USE / SigUSD), settled in REAL NATIVE BITCOIN verified trustlessly inside Ergo L1
  // consensus via BitcoinHeaderRelay SPV — with ZERO bridge guards, ZERO price oracles, ZERO gas
  // required by the claimant (0.000 ERG wallet default claim), and wrapped behind a 64-byte
  // EIP-0055 `executeFromVar[SigmaProp](7)` resting box stub!
  //
  // Composes natively with MIT `a-shannon/ergo-bitcoin-spv` (`@upwindstrategy`) `BitcoinHeaderRelay`
  // (`CONTEXT.dataInputs(0)`, R5=[tipHeight, nBits, epochStart], R8=AvlTree(be64(h+1) -> hash||mRoot||work))
  // and incorporates its CVE-2017-12842 paired-coinbase SPV verifier and self-funded fee pattern (MIT).
  //
  // Box Layout:
  //   tokens : Any collateral tokens (rsBTC, USE, SigUSD, etc.) — conserved 100% identically!
  //   value  : Collateral ERG (or >= 0.003 ERG self-funded fee buffer for 0.000 ERG agent claims)
  //   R4     : Coll[Byte] (22..67B) — expectedBtcSpk (current beneficiary's native BTC scriptPubKey; rotates on Action 0!)
  //   R5     : Coll[Long] (5)       — [minSats, minConfs, minBtcHeight, maturityErgoHeight, endorsementCount]
  //   R6     : Coll[Byte] (66B)     — debtorBankPk33 || beneficiaryPk33 (beneficiaryPk33 rotates on Action 0!)
  //   R7     : Coll[Byte] (64B)     — debtorPropHash32 || beneficiaryPropHash32 (beneficiaryPropHash rotates on Action 0!)
  //   R8     : Coll[Byte] (32B)     — relayNftId32 (pins the live BitcoinHeaderRelay singleton NFT)
  //   R9     : Coll[Byte] (32B)     — workPredicateHash32 (immutable EXEC.X86.V1 / real-bill spec commitment)
  //
  // Context Variables:
  //   #0: Coll[Byte] — strippedTx (Path 1 SPV settlement)
  //   #1: Coll[Byte] — txSibs (Path 1 Merkle siblings, 32B * depth)
  //   #2: Coll[Byte] — cbPacked (Path 1 u16be(cbLen) || strippedCoinbase || cbSibs, CVE-2017-12842)
  //   #3: Coll[Byte] — metaAndAvl (be64(btcHeight) || be64(txIndex) || be64(targetVout) || avlLookupProof)
  //   #4: Byte       — action (0=factor_endorse, 1=btc_spv_settle_0B, 2=zero_erg_default_claim_0B, 3=coop_clear_release)
  //   #7: Coll[Byte] — V14 verifier AST (verified & executed by 64B resting stub `executeFromVar[SigmaProp](7)`)

  val minerFeePropBytes = fromBase16(
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
  )
  val maxClaimFee = 2000000L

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
    maturityH > 0L &&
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
    val benefPk           = decodePoint(benefPkBytes)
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
      // Path 0: Atomic On-Chain Commercial Paper Factoring / Endorsement
      // Beneficiary rotates R4 (native BTC payout scriptPubKey), beneficiaryPk, and beneficiaryPropHash
      // while debtor, collateral, satoshi face value, relay NFT, and work predicate stay 100% immutable!
      val nSpk      = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      val nTerms    = out0.R5[Coll[Long]].getOrElse(Coll[Long]())
      val nParties  = out0.R6[Coll[Byte]].getOrElse(Coll[Byte]())
      val nHashes   = out0.R7[Coll[Byte]].getOrElse(Coll[Byte]())
      val nRelay    = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
      val nWorkPred = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

      val factorPreserved =
        HEIGHT.toLong < maturityH &&
        out0.propositionBytes == SELF.propositionBytes &&
        tokensConserved &&
        out0.value >= SELF.value &&
        nSpk.size >= 22 &&
        nSpk.size <= 67 &&
        nTerms == Coll(minSats, minConfs, minBtcHeight, maturityH, endorseCnt + 1L) &&
        nParties.size == 66 &&
        nParties.slice(0, 33) == debtorPkBytes &&
        nParties.slice(33, 66) != benefPkBytes &&
        nHashes.size == 64 &&
        nHashes.slice(0, 32) == debtorPropHash &&
        nRelay == relayNftId &&
        nWorkPred == workPredHash

      sigmaProp(factorPreserved) && proveDlog(benefPk)
    } else if (action == 2.toByte) {
      // Path 2: 0.000 ERG Gasless Default Collateral Seizure (0 B signature proof!)
      // If native BTC was NOT settled before maturityH, anyone (even a 0-ERG agent) delivers 100%
      // of locked rsBTC / USE / SigUSD / ERG collateral straight to current beneficiaryPropHash.
      val defaultClaimOk =
        HEIGHT.toLong >= maturityH &&
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == benefPropHash

      sigmaProp(defaultClaimOk)
    } else if (action == 3.toByte) {
      // Path 3: Off-Chain Multilateral Clearing / Cooperative Early Collateral Release
      val coopReleaseOk =
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == debtorPropHash

      sigmaProp(coopReleaseOk) && proveDlog(benefPk)
    } else if (action == 1.toByte) {
      // Path 1: Trustless Native Bitcoin Mainnet SPV Settlement (0 B signature proof! Zero oracle!)
      val toDebtorOk =
        HEIGHT.toLong < maturityH &&
        tokensConserved &&
        valueConservedOk &&
        blake2b256(out0.propositionBytes) == debtorPropHash &&
        CONTEXT.dataInputs.size > 0

      val spvOk = if (toDebtorOk) {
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
            val tipHeight  = relayMeta(0)
            val safeMeta   = if (metaAndAvl.size >= 24) metaAndAvl else longToByteArray(0L) ++ longToByteArray(0L) ++ longToByteArray(0L)
            val btcHeight  = byteArrayToLong(safeMeta.slice(0, 8))
            val txIndex    = byteArrayToLong(safeMeta.slice(8, 16))
            val targetVout = byteArrayToLong(safeMeta.slice(16, 24))
            val avlProof   = if (metaAndAvl.size > 24) metaAndAvl.slice(24, metaAndAvl.size) else Coll[Byte]()

            val confsOk =
              txIndex >= 1L &&
              btcHeight >= minBtcHeight &&
              tipHeight >= btcHeight &&
              (tipHeight - btcHeight + 1L) >= minConfs

            if (confsOk) {
              val hdrValOpt = headersTree.get(longToByteArray(btcHeight + 1L), avlProof)
              if (hdrValOpt.isDefined && hdrValOpt.get.size == 96) {
                val expectedRoot = hdrValOpt.get.slice(32, 64)
                val safeCb       = if (cbPacked.size >= 2) cbPacked else Coll(0.toByte, 0.toByte)
                val c0           = if (safeCb(0) < 0) safeCb(0).toInt + 256 else safeCb(0).toInt
                val c1           = if (safeCb(1) < 0) safeCb(1).toInt + 256 else safeCb(1).toInt
                val cbLen        = c0 * 256 + c1

                if (2 + cbLen <= cbPacked.size) {
                  val cbBytes = cbPacked.slice(2, 2 + cbLen)
                  val cbSibs  = cbPacked.slice(2 + cbLen, cbPacked.size)
                  val depth   = txSibs.size / 32

                  // CVE-2017-12842 5-predicate paired coinbase proof at identical Merkle depth
                  val cbValid =
                    if (cbBytes.size >= 42 && cbBytes.size != 64 && cbSibs.size == txSibs.size && depth >= 1 && depth <= 16) {
                      cbBytes(4) == 1.toByte &&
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
                      val slots16  = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15)
                      val inCntRaw = if (strippedTx.size >= 5) {
                        val b = strippedTx(4)
                        if (b < 0) b.toInt + 256 else b.toInt
                      } else 0
                      val inCntOk  = inCntRaw >= 1 && inCntRaw <= 16

                      val afterInputs = if (inCntOk) {
                        slots16.fold((true, 5), { (st: (Boolean, Int), idx: Int) =>
                          if (!st._1 || idx >= inCntRaw) st
                          else {
                            val off = st._2
                            if (off + 37 > strippedTx.size) (false, off)
                            else {
                              val tag = if (strippedTx(off + 36) < 0) strippedTx(off + 36).toInt + 256 else strippedTx(off + 36).toInt
                              val lenParse = if (tag < 253) {
                                (true, (tag, 1))
                              } else if (tag == 253 && off + 39 <= strippedTx.size) {
                                val lo = if (strippedTx(off + 37) < 0) strippedTx(off + 37).toInt + 256 else strippedTx(off + 37).toInt
                                val hi = if (strippedTx(off + 38) < 0) strippedTx(off + 38).toInt + 256 else strippedTx(off + 38).toInt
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
                        val outCntOff = afterInputs._2
                        val outCntRaw = if (strippedTx(outCntOff) < 0) strippedTx(outCntOff).toInt + 256 else strippedTx(outCntOff).toInt
                        val outCntOk  = outCntRaw >= 1 && outCntRaw <= 16 && targetVout >= 0L && targetVout < outCntRaw.toLong

                        if (outCntOk) {
                          val afterOutputs = slots16.fold(((true, outCntOff + 1), false), { (st: ((Boolean, Int), Boolean), idx: Int) =>
                            if (!st._1._1 || idx >= outCntRaw) st
                            else {
                              val off = st._1._2
                              if (off + 9 > strippedTx.size) ((false, off), false)
                              else {
                                val s7 = if (strippedTx(off + 7) < 0) strippedTx(off + 7).toLong + 256L else strippedTx(off + 7).toLong
                                val s6 = if (strippedTx(off + 6) < 0) strippedTx(off + 6).toLong + 256L else strippedTx(off + 6).toLong
                                val s5 = if (strippedTx(off + 5) < 0) strippedTx(off + 5).toLong + 256L else strippedTx(off + 5).toLong
                                val s4 = if (strippedTx(off + 4) < 0) strippedTx(off + 4).toLong + 256L else strippedTx(off + 4).toLong
                                val s3 = if (strippedTx(off + 3) < 0) strippedTx(off + 3).toLong + 256L else strippedTx(off + 3).toLong
                                val s2 = if (strippedTx(off + 2) < 0) strippedTx(off + 2).toLong + 256L else strippedTx(off + 2).toLong
                                val s1 = if (strippedTx(off + 1) < 0) strippedTx(off + 1).toLong + 256L else strippedTx(off + 1).toLong
                                val s0 = if (strippedTx(off) < 0) strippedTx(off).toLong + 256L else strippedTx(off).toLong
                                val sats =
                                  s0 + s1 * 256L + s2 * 65536L + s3 * 16777216L +
                                  s4 * 4294967296L + s5 * 1099511627776L + s6 * 281474976710656L

                                val tag = if (strippedTx(off + 8) < 0) strippedTx(off + 8).toInt + 256 else strippedTx(off + 8).toInt
                                val spkParse = if (tag < 253) {
                                  (true, (tag, 1))
                                } else if (tag == 253 && off + 11 <= strippedTx.size) {
                                  val lo = if (strippedTx(off + 9) < 0) strippedTx(off + 9).toInt + 256 else strippedTx(off + 9).toInt
                                  val hi = if (strippedTx(off + 10) < 0) strippedTx(off + 10).toInt + 256 else strippedTx(off + 10).toInt
                                  val v  = lo + hi * 256
                                  (v >= 253, (v, 3))
                                } else {
                                  (false, (0, 0))
                                }
                                val spkStart = off + 8 + spkParse._2._2
                                val nextOff  = spkStart + spkParse._2._1
                                val boundsOk = spkParse._1 && s7 == 0L && sats <= 2100000000000000L && nextOff <= strippedTx.size
                                val matchedHere =
                                  if (boundsOk && idx.toLong == targetVout) {
                                    sats >= minSats && strippedTx.slice(spkStart, nextOff) == expectedSpk
                                  } else st._2
                                ((boundsOk, nextOff), matchedHere)
                              }
                            }
                          })
                          afterOutputs._1._1 && afterOutputs._2 && (afterOutputs._1._2 + 4 == strippedTx.size)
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
