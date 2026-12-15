{
  // Valun V18: Zero-Knowledge Multilateral Cycle Netting Covenant (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Atomically cancels a confidential circular debt cycle of K obligations (3 <= K <= 8:
  // A -> B -> C -> A, or 4-party A -> B -> C -> D -> A, etc.) in ONE single Ergo L1 transaction
  // with ZERO base money moved and ZERO bilateral invoice amounts or wallet addresses leaked on-chain!
  //
  // Operation Ironclad v0.9.3+ Security Hardening Baked In From Day One:
  //   1. Authenticated Origination (`authTokenId`): Every obligation box carries `(authTokenId, 1L)` in
  //      `tokens(0)`, blocking unauthenticated fake bill injection. Extinguished bills MUST atomically
  //      burn their `authTokenId` (`totalAuthOut == survivingCount`, zero token escape!).
  //   2. True 64-Bit Native L1 Range Proofs (`Range64`, 64x `COR(ProveDlog(C_b), ProveDlog(C_b * -H))`):
  //      - Leader (`INPUTS(0)`) proves `C_delta * (-H)` in `[0, 2^64 - 1]` -> strictly enforces `Delta >= 1`
  //        (kills Delta == 0 no-op spam AND negative-wrap Delta inflation in Ergo L1 consensus!).
  //      - Leader proves surviving `OUTPUTS(0).R5` in `[0, 2^64 - 1]`; each Follower `INPUTS(i)` proves
  //        its own surviving `OUTPUTS(i).R5` in `[0, 2^64 - 1]` (distributing VM cost across all K inputs
  //        and killing `v_i' < 0` modular underflow in Ergo L1 consensus!).
  //   3. Single Shared `C_delta` Binding (Zero Mismatched-Delta Inflation):
  //      - Leader (`INPUTS(0)`) validates ALL K edges `i in 0..K-1` against the SINGLE `C_delta` commitment:
  //          * Partial residual: `in_i.R5 == C_delta * out_i.R5 * deltaR_i` && `proveDlog(deltaR_i)`
  //          * Full 100% wipeout: `in_i.R5 == C_delta * deltaR_i` && `proveDlog(deltaR_i)`
  //      - Transaction-wide `allV18In.size == K` (`3 <= K <= 8`) vs Action 1 (`allV18In.size == 1`) makes
  //        Leader Action 0 and Follower Action 0 strictly inseparable and mutually exclusive with Action 1!
  //   4. Simple Closed Cycle & Anti-Replay:
  //      - Blinded 33B stealth counterparty tags (`R4 = debtorTag33 || creditorTag33`), `debtor_i != creditor_i`
  //        (blocks self-loops), `creditor_i == debtor_{(i+1) % K}` (closed cycle), pairwise distinct `debtor_i`
  //        (blocks figure-8 replay), and pairwise distinct `billId32 = R6.slice(0, 32)` (blocks duplicate replay).
  //   5. ERG Collateral Protection & Anti-Fee-Siphon:
  //      - `OUTPUTS(i).value >= INPUTS(i).value` for ALL `i in 0..K-1`, total miner fee `<= 2,000,000` nanoERG,
  //        and immutable `R8 = blake2b256(collateralReturnScript)` on 100% wipeout (blocks ERG theft!).
  //
  // NUMS Secondary Generator H on secp256k1 (zero trapdoor):
  //   H  = 024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53
  //  -H  = 034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53
  //
  // Obligation Box Layout:
  //   tokens(0): (authTokenId, 1L)
  //   R4: Coll[Byte] (66B) - debtorTag33 (33B) || creditorTag33 (33B)
  //   R5: GroupElement     - C_i = v_i * H + r_i * G (Pedersen commitment to hidden face obligation)
  //   R6: Coll[Byte] (64B) - billId32 (32B) || saltedSpecHash32 (32B)
  //   R7: Coll[Long] (4)   - [maturityHeight, minBoxValue, cycleCount, flags]
  //   R8: Coll[Byte] (32B) - collateralReturnPropHash32 = blake2b256(returnScript)
  //
  // Context Variables:
  //   #0: Byte               - action (0 = CYCLE_NET, 1 = DIRECT_REDEEM_OR_EXTINGUISH)
  //   #1: Int                - K (cycle length, Leader action 0) | myIdx (1..K-1, Follower action 0)
  //   #2: GroupElement       - C_delta (shared clearing commitment, Leader action 0)
  //   #3: Coll[GroupElement] - deltaRs (K points: deltaR_0..deltaR_{K-1}, Leader action 0)
  //   #4: Coll[GroupElement] - 64 MSB-first bit commitments:
  //                              * Leader action 0: for `C_delta * (-H)` (proves Delta >= 1)
  //                              * Follower action 0 (if surviving): for `OUTPUTS(myIdx).R5` (proves v_i' >= 0)
  //   #5: Coll[GroupElement] - 64 MSB-first bit commitments for `OUTPUTS(0).R5` (Leader action 0, if surviving)

  val negH         = decodePoint(fromBase16("034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val minerFeeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val rangeBitsLen = 64
  val maxMinerFee  = 2000000L

  val action       = getVar[Byte](0).getOrElse((-1).toByte)
  val selfPropHash = blake2b256(SELF.propositionBytes)

  val selfHasAuth  = if (SELF.tokens.size == 1) SELF.tokens(0)._2 == 1L else false
  val authTokenId  = if (selfHasAuth) SELF.tokens(0)._1 else Coll[Byte]()

  val selfR4       = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val selfR5Opt    = SELF.R5[GroupElement]
  val selfR6       = SELF.R6[Coll[Byte]].getOrElse(Coll[Byte]())
  val selfR7       = SELF.R7[Coll[Long]].getOrElse(Coll[Long]())
  val selfR8       = SELF.R8[Coll[Byte]].getOrElse(Coll[Byte]())

  val selfR4Ok     = if (selfR4.size == 66) {
    val d0 = selfR4(0)
    val c0 = selfR4(33)
    (d0 == 2.toByte || d0 == 3.toByte) &&
    (c0 == 2.toByte || c0 == 3.toByte) &&
    (selfR4.slice(0, 33) != selfR4.slice(33, 66))
  } else false
  val selfR7Ok     = if (selfR7.size == 4) (selfR7(1) >= 1000000L && selfR7(2) >= 0L) else false

  val selfShapeOk  =
    selfHasAuth &&
    selfR4Ok &&
    selfR5Opt.isDefined &&
    selfR6.size == 64 &&
    selfR7Ok &&
    selfR8.size == 32 &&
    selfR8 != selfPropHash

  val allV18In     = INPUTS.filter({ (b: Box) => b.propositionBytes == SELF.propositionBytes })
  val totalMinerFee = OUTPUTS.fold(0L, { (acc: Long, o: Box) =>
    if (blake2b256(o.propositionBytes) == minerFeeHash) acc + o.value else acc
  })
  val totalAuthOut = OUTPUTS.flatMap({ (o: Box) => o.tokens }).fold(0L, { (acc: Long, t: (Coll[Byte], Long)) =>
    if (t._1 == authTokenId) acc + t._2 else acc
  })

  if (!selfShapeOk || totalMinerFee > maxMinerFee) {
    sigmaProp(false)
  } else if (action == 0.toByte) {
    // Action 0: CYCLE_NET (Leader-Follower Atomic Zero-Knowledge Multilateral Cycle Netting)
    val k          = allV18In.size
    val kBoundsOk  = k >= 3 && k <= 8 && INPUTS.size >= k && OUTPUTS.size >= k
    val isLeader   = INPUTS(0).id == SELF.id

    if (!kBoundsOk) {
      sigmaProp(false)
    } else if (isLeader) {
      // =========================================================================
      // CYCLE LEADER (`INPUTS(0)`):
      //   - Verifies closed simple K-cycle (3 <= K <= 8), authTokenId, anti-replay,
      //     zero ERG siphon, exact auth-token burn on full wipeout, and ALL K edge
      //     homomorphic equations against ONE shared `C_delta`.
      //   - Verifies `Range64(C_delta * -H)` (`Delta >= 1`) + `Range64(OUTPUTS(0).R5)`
      //     if edge 0 survives + `ProveDlog(deltaR_i)` for all `i in 0..K-1`.
      // =========================================================================
      val kVarOpt      = getVar[Int](1)
      val cDeltaOpt    = getVar[GroupElement](2)
      val cDelta       = cDeltaOpt.getOrElse(groupGenerator)
      val deltaRsOpt   = getVar[Coll[GroupElement]](3)
      val deltaRs      = deltaRsOpt.getOrElse(Coll[GroupElement]())
      val deltaBitsOpt = getVar[Coll[GroupElement]](4)
      val deltaBits    = deltaBitsOpt.getOrElse(Coll[GroupElement]())
      val out0BitsOpt  = getVar[Coll[GroupElement]](5)
      val out0Bits     = out0BitsOpt.getOrElse(Coll[GroupElement]())

      val cycleIn  = INPUTS.slice(0, k)
      val cycleOut = OUTPUTS.slice(0, k)

      val totalAuthIn = INPUTS.flatMap({ (b: Box) => b.tokens }).fold(0L, { (acc: Long, t: (Coll[Byte], Long)) =>
        if (t._1 == authTokenId) acc + t._2 else acc
      })

      val allInputsValid = cycleIn.forall({ (inB: Box) =>
        val r4 = inB.R4[Coll[Byte]].getOrElse(Coll[Byte]())
        val r6 = inB.R6[Coll[Byte]].getOrElse(Coll[Byte]())
        val r7 = inB.R7[Coll[Long]].getOrElse(Coll[Long]())
        val r8 = inB.R8[Coll[Byte]].getOrElse(Coll[Byte]())
        val tokOk = if (inB.tokens.size == 1) (inB.tokens(0) == SELF.tokens(0)) else false
        val r4Ok  = if (r4.size == 66) {
          val d0 = r4(0)
          val c0 = r4(33)
          (d0 == 2.toByte || d0 == 3.toByte) &&
          (c0 == 2.toByte || c0 == 3.toByte) &&
          (r4.slice(0, 33) != r4.slice(33, 66))
        } else false
        val r7Ok  = if (r7.size == 4) (r7(0) > HEIGHT.toLong && r7(1) >= 1000000L && r7(2) >= 0L) else false
        inB.propositionBytes == SELF.propositionBytes &&
        tokOk &&
        r4Ok &&
        inB.R5[GroupElement].isDefined &&
        r6.size == 64 &&
        r7Ok &&
        r8.size == 32 &&
        r8 != selfPropHash
      })

      // Closed Hamiltonian cycle: creditor_i == debtor_{(i+1) % K} + pairwise distinct debtors & billId32
      val cycleTopologyOk = if (allInputsValid) {
        val linksClosed = cycleIn.indices.forall({ (i: Int) =>
          val credI   = cycleIn(i).R4[Coll[Byte]].getOrElse(Coll[Byte]()).slice(33, 66)
          val nextIdx = if (i + 1 < k) i + 1 else 0
          val nextDeb = cycleIn(nextIdx).R4[Coll[Byte]].getOrElse(Coll[Byte]()).slice(0, 33)
          credI == nextDeb
        })
        val distinctNodesAndBills = cycleIn.indices.forall({ (i: Int) =>
          val debI  = cycleIn(i).R4[Coll[Byte]].getOrElse(Coll[Byte]()).slice(0, 33)
          val billI = cycleIn(i).R6[Coll[Byte]].getOrElse(Coll[Byte]()).slice(0, 32)
          cycleIn.indices.forall({ (j: Int) =>
            if (j <= i) true
            else {
              val debJ  = cycleIn(j).R4[Coll[Byte]].getOrElse(Coll[Byte]()).slice(0, 33)
              val billJ = cycleIn(j).R6[Coll[Byte]].getOrElse(Coll[Byte]()).slice(0, 32)
              debI != debJ && billI != billJ
            }
          })
        })
        linksClosed && distinctNodesAndBills
      } else false

      val varsShapeOk =
        kVarOpt.isDefined &&
        kVarOpt.getOrElse(0) == k &&
        cDeltaOpt.isDefined &&
        deltaRsOpt.isDefined &&
        deltaRs.size == k &&
        deltaBitsOpt.isDefined &&
        deltaBits.size == rangeBitsLen &&
        totalAuthIn == k.toLong

      // Verify every edge i in 0..K-1 against the SINGLE shared C_delta
      val allEdgesValid = if (cycleTopologyOk && varsShapeOk) {
        cycleIn.indices.forall({ (i: Int) =>
          val inI    = cycleIn(i)
          val outI   = cycleOut(i)
          val cInI   = inI.R5[GroupElement].getOrElse(groupGenerator)
          val drI    = deltaRs(i)
          val inR4   = inI.R4[Coll[Byte]].getOrElse(Coll[Byte]())
          val inR6   = inI.R6[Coll[Byte]].getOrElse(Coll[Byte]())
          val inR7   = inI.R7[Coll[Long]].getOrElse(Coll[Long]())
          val inR8   = inI.R8[Coll[Byte]].getOrElse(Coll[Byte]())

          if (outI.propositionBytes == SELF.propositionBytes) {
            val outR5Opt = outI.R5[GroupElement]
            val cOutI    = outR5Opt.getOrElse(groupGenerator)
            val outR7    = outI.R7[Coll[Long]].getOrElse(Coll[Long]())
            val outR7Ok  = if (outR7.size == 4) (
              outR7(0) == inR7(0) &&
              outR7(1) == inR7(1) &&
              outR7(2) == inR7(2) + 1L &&
              outR7(3) == inR7(3)
            ) else false
            outI.value >= inI.value &&
            outI.value >= inR7(1) &&
            outI.tokens == inI.tokens &&
            outI.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == inR4 &&
            outR5Opt.isDefined &&
            outI.R6[Coll[Byte]].getOrElse(Coll[Byte]()) == inR6 &&
            outR7Ok &&
            outI.R8[Coll[Byte]].getOrElse(Coll[Byte]()) == inR8 &&
            cInI == cDelta.multiply(cOutI).multiply(drI)
          } else if (blake2b256(outI.propositionBytes) == inR8) {
            outI.value >= inI.value &&
            outI.tokens.size == 0 &&
            cInI == cDelta.multiply(drI)
          } else {
            false
          }
        })
      } else false

      // Auth token conservation: extinguished edges MUST burn their authTokenId (zero escape!)
      val survivingCount = cycleOut.fold(0L, { (acc: Long, o: Box) =>
        if (o.propositionBytes == SELF.propositionBytes) acc + 1L else acc
      })
      val authBurnOk = totalAuthOut == survivingCount

      // Strict Delta >= 1 Horner reconstruction: sum_{b=0..63} 2^b * deltaBits(b) == C_delta * (-H)
      val deltaReconOk = if (varsShapeOk) {
        val reconD = deltaBits.slice(1, rangeBitsLen).fold(deltaBits(0), { (acc: GroupElement, ci: GroupElement) =>
          acc.multiply(acc).multiply(ci)
        })
        reconD == cDelta.multiply(negH)
      } else false

      // Surviving edge 0 Range64 Horner reconstruction
      val out0          = cycleOut(0)
      val out0Surviving = out0.propositionBytes == SELF.propositionBytes
      val out0BitsOk    = if (out0Surviving) {
        if (out0BitsOpt.isDefined && out0Bits.size == rangeBitsLen) {
          val recon0 = out0Bits.slice(1, rangeBitsLen).fold(out0Bits(0), { (acc: GroupElement, ci: GroupElement) =>
            acc.multiply(acc).multiply(ci)
          })
          recon0 == out0.R5[GroupElement].getOrElse(groupGenerator)
        } else false
      } else true

      if (allEdgesValid && authBurnOk && deltaReconOk && out0BitsOk) {
        val deltaRangeZk = deltaBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
          acc && (proveDlog(ci) || proveDlog(ci.multiply(negH)))
        })
        val out0RangeZk = if (out0Surviving) {
          out0Bits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
            acc && (proveDlog(ci) || proveDlog(ci.multiply(negH)))
          })
        } else {
          sigmaProp(true)
        }
        val deltaRsZk = deltaRs.fold(sigmaProp(true), { (acc: SigmaProp, dr: GroupElement) =>
          acc && proveDlog(dr)
        })
        deltaRangeZk && out0RangeZk && deltaRsZk
      } else {
        sigmaProp(false)
      }
    } else {
      // =========================================================================
      // CYCLE FOLLOWER (`INPUTS(myIdx)`, `1 <= myIdx < K`):
      //   - Verifies Leader `INPUTS(0)` is an authentic same-authToken V18 box AND
      //     all `INPUTS(0..K-1)` are V18 boxes (forcing Leader to run Action 0!).
      //   - If surviving: verifies native L1 `Range64` on `OUTPUTS(myIdx).R5` (`v_i' >= 0`).
      //   - If extinguished: verifies collateral returned to `SELF.R8` & `authTokenId` burned.
      // =========================================================================
      val myIdxOpt  = getVar[Int](1)
      val myIdx     = myIdxOpt.getOrElse(-1)
      val idxOk     = myIdxOpt.isDefined && myIdx >= 1 && myIdx < k
      val safeMyIdx = if (idxOk) myIdx else 0
      val leaderTokOk = if (INPUTS(0).tokens.size == 1) (INPUTS(0).tokens(0) == SELF.tokens(0)) else false

      val leaderBoundOk =
        idxOk &&
        INPUTS(safeMyIdx).id == SELF.id &&
        INPUTS(0).propositionBytes == SELF.propositionBytes &&
        leaderTokOk &&
        INPUTS.slice(0, k).forall({ (b: Box) => b.propositionBytes == SELF.propositionBytes })

      if (!leaderBoundOk) {
        sigmaProp(false)
      } else {
        val outSelf = OUTPUTS(safeMyIdx)
        if (outSelf.propositionBytes == SELF.propositionBytes) {
          val myBitsOpt = getVar[Coll[GroupElement]](4)
          val myBits    = myBitsOpt.getOrElse(Coll[GroupElement]())
          val outR5Opt  = outSelf.R5[GroupElement]
          val reconOk   = if (myBitsOpt.isDefined && myBits.size == rangeBitsLen && outR5Opt.isDefined) {
            val reconI = myBits.slice(1, rangeBitsLen).fold(myBits(0), { (acc: GroupElement, ci: GroupElement) =>
              acc.multiply(acc).multiply(ci)
            })
            reconI == outR5Opt.getOrElse(groupGenerator)
          } else false

          if (reconOk && outSelf.value >= SELF.value && outSelf.tokens == SELF.tokens) {
            myBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
              acc && (proveDlog(ci) || proveDlog(ci.multiply(negH)))
            })
          } else {
            sigmaProp(false)
          }
        } else if (blake2b256(outSelf.propositionBytes) == selfR8) {
          sigmaProp(outSelf.value >= SELF.value && outSelf.tokens.size == 0)
        } else {
          sigmaProp(false)
        }
      }
    }
  } else if (action == 1.toByte) {
    // Action 1: DIRECT_REDEEM_OR_EXTINGUISH (strictly single V18 box: allV18In.size == 1!)
    //   - Burns `authTokenId` (`totalAuthOut == 0L`) so zero auth tokens escape.
    //   - Before maturity: requires bilateral cooperative signatures `ProveDlog(debtorTag) && ProveDlog(creditorTag)`.
    //   - At/after maturity (`HEIGHT >= maturityHeight`): allows `ProveDlog(creditorTag)` returning
    //     100% of collateral to immutable `collateralReturnPropHash32` (`SELF.R8`) with zero tokens.
    val singleBoxOk =
      allV18In.size == 1 &&
      INPUTS(0).id == SELF.id &&
      OUTPUTS.size >= 1 &&
      totalAuthOut == 0L

    if (!singleBoxOk) {
      sigmaProp(false)
    } else {
      val safeDeb    = if (singleBoxOk && selfR4Ok) selfR4.slice(0, 33) else groupGenerator.getEncoded
      val safeCred   = if (singleBoxOk && selfR4Ok) selfR4.slice(33, 66) else groupGenerator.getEncoded
      val debPk      = decodePoint(safeDeb)
      val credPk     = decodePoint(safeCred)
      val out0       = OUTPUTS(0)
      val maturityOk =
        HEIGHT.toLong >= selfR7(0) &&
        blake2b256(out0.propositionBytes) == selfR8 &&
        out0.value >= SELF.value &&
        out0.tokens.size == 0

      if (maturityOk) {
        proveDlog(credPk)
      } else {
        proveDlog(debPk) && proveDlog(credPk)
      }
    }
  } else {
    sigmaProp(false)
  }
}
