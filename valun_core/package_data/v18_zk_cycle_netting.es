{
  // Valun V18: Zero-Knowledge Multilateral Cycle Netting Covenant (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Atomically cancels a confidential circular debt cycle of K obligations (3 <= K <= 16:
  // A -> B -> C -> A, or 4-party A -> B -> C -> D -> A, etc.) in ONE single Ergo L1 transaction
  // without disclosing face values. Collateral, fees, tags and the survival pattern remain visible.
  //
  // Operation Ironclad v0.9.3+ Security Hardening Baked In From Day One:
  //   1. Authenticated Origination (`authTokenId`): Every obligation box carries `(authTokenId, 1L)` in
  //      `tokens(0)`, blocking unauthenticated fake bill injection. Extinguished bills MUST atomically
  //      burn their `authTokenId` (`totalAuthOut == survivingCount`, zero token escape!).
  //   2. True 64-Bit Native L1 Range Proofs (`Range64`, 64x `COR(ProveDlog(C_b), ProveDlog(C_b * -H))`):
  //      - Leader proves Delta minus the highest floor in [0, 2^64 - 1].
  //        Each input also requires its own creditor's signature, even on full wipeout.
  //      - Leader proves surviving `OUTPUTS(0).R5` in `[0, 2^64 - 1]`; each Follower `INPUTS(i)` proves
  //        its own surviving `OUTPUTS(i).R5` in `[0, 2^64 - 1]` (distributing VM cost across all K inputs
  //        and killing `v_i' < 0` modular underflow in Ergo L1 consensus!).
  //   3. Single Shared `C_delta` Binding (Zero Mismatched-Delta Inflation):
  //      - Leader (`INPUTS(0)`) validates ALL K edges `i in 0..K-1` against the SINGLE `C_delta` commitment:
  //          * Partial residual: `in_i.R5 == C_delta * out_i.R5 * deltaR_i` && `proveDlog(deltaR_i)`
  //          * Full 100% wipeout: `in_i.R5 == C_delta * deltaR_i` && `proveDlog(deltaR_i)`
  //      - Transaction-wide `allV18In.size == K` (`3 <= K <= 16`) vs Action 1 (`allV18In.size == 1`) makes
  //        Leader Action 0 and Follower Action 0 strictly inseparable and mutually exclusive with Action 1!
  //   4. Simple Closed Cycle & Anti-Replay:
  //      - Blinded 33B stealth counterparty tags (`R4 = debtorTag33 || creditorTag33`), `debtor_i != creditor_i`
  //        (blocks self-loops), `creditor_i == debtor_{(i+1) % K}` (closed cycle), pairwise distinct `debtor_i`
  //        (blocks figure-8 replay), and pairwise distinct `billId32 = R6.slice(0, 32)` (blocks duplicate replay).
  //   5. ERG Collateral Protection & Anti-Fee-Siphon:
  //      - `OUTPUTS(i).value >= INPUTS(i).value` for ALL `i in 0..K-1`, total miner fee `<= 2,000,000` nanoERG,
  //        and immutable debtor return destination on full wipeout.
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
  //   R7: Coll[Long] (4)   - [maturityHeight, minBoxValue, cycleCount, minDelta (0 defaults to 1000)]
  //   R8: Coll[Byte]       - debtorReturnPropHash32 || creditorDefaultPropHash32
  //                          Legacy 32B uses a shared destination with no debtor rescue.
  //
  // Context Variables:
  //   #0: Byte               - action (0 = CYCLE_NET, 1 = DIRECT_REDEEM_OR_EXTINGUISH)
  //   #1: Int                - K (cycle length, Leader action 0) | myIdx (1..K-1, Follower action 0)
  //   #2: GroupElement       - C_delta (shared clearing commitment, Leader action 0)
  //   #3: Coll[GroupElement] - optional legacy deltaRs (must equal derived points)
  //   #4: Coll[GroupElement] - 64 MSB-first bit commitments:
  //                              * Leader action 0: for C_delta * (-H)^minFloor
  //                              * Follower action 0 (if surviving): for `OUTPUTS(myIdx).R5` (proves v_i' >= 0)
  //   #5: Coll[GroupElement] - 64 MSB-first bit commitments for `OUTPUTS(0).R5` (Leader action 0, if surviving)

  val negH         = decodePoint(fromBase16("034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val minerFeeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val action       = getVar[Byte](0).getOrElse((-1).toByte)
  val script       = SELF.propositionBytes
  val scriptHash   = blake2b256(script)
  val token        = SELF.tokens
  val authId       = if (token.size == 1) token(0)._1 else Coll[Byte]()
  val ins          = INPUTS.filter({ (b: Box) => b.propositionBytes == script })
  val k            = ins.size

  def hasShape(b: Box) = {
    val tags = b.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val info = b.R7[Coll[Long]].getOrElse(Coll[Long]())
    val ret  = b.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    if (tags.size == 66 && info.size == 4) {
      val d = tags(0)
      val c = tags(33)
      (d == 2.toByte || d == 3.toByte) &&
      (c == 2.toByte || c == 3.toByte) &&
      tags.slice(0, 33) != tags.slice(33, 66) &&
      b.R5[GroupElement].isDefined &&
      b.R6[Coll[Byte]].getOrElse(Coll[Byte]()).size == 64 &&
      info(1) >= 1000000L && info(2) >= 0L &&
      (info(3) == 0L || info(3) >= 1000L) &&
      (ret.size == 32 || ret.size == 64) &&
      ret.slice(0, 32) != scriptHash && ret.slice(32, 64) != scriptHash
    } else false
  }

  def authCount(boxes: Coll[Box]) = boxes.flatMap({ (b: Box) => b.tokens }).fold(0L, {
    (acc: Long, t: (Coll[Byte], Long)) => if (t._1 == authId) acc + t._2 else acc
  })

  def range64(pair: (Coll[GroupElement], GroupElement)) = {
    val proof = pair._1
    val target = pair._2
    if (proof.size == 64) {
      val recon = proof.slice(1, 64).fold(proof(0), { (a: GroupElement, p: GroupElement) =>
        a.multiply(a).multiply(p)
      })
      if (recon == target) {
        proof.fold(sigmaProp(true), { (a: SigmaProp, p: GroupElement) =>
          a && (proveDlog(p) || proveDlog(p.multiply(negH)))
        })
      } else sigmaProp(false)
    } else sigmaProp(false)
  }

  val fee = OUTPUTS.fold(0L, { (a: Long, b: Box) =>
    if (blake2b256(b.propositionBytes) == minerFeeHash) a + b.value else a
  })
  val authOk = if (token.size == 1) token(0)._2 == 1L else false

  if (!authOk || !(hasShape(SELF)) || fee > 2000000L) {
    sigmaProp(false)
  } else {
    val tagsSelf = SELF.R4[Coll[Byte]].get
    val cred = proveDlog(decodePoint(tagsSelf.slice(33, 66)))
    if (action == 0.toByte && k >= 3 && k <= 16 && OUTPUTS.size >= k && INPUTS.slice(0, k) == ins) {
      // The leader takes argument k. Only followers may use 1..k-1.
      val arg = getVar[Int](1).getOrElse(-1)
      val outs = OUTPUTS.slice(0, k)
      val points = getVar[Coll[GroupElement]](4).getOrElse(Coll[GroupElement]())
      val idx = if (arg == k) 0 else arg
      val bound = arg >= 1 && arg <= k && ins(idx).id == SELF.id && ins(0).tokens == token
      if (!bound) sigmaProp(false) else {
        // Each input proves consent and its own range. Input zero checks all payouts.
        val out = outs(idx)
        val ownProof = if (out.propositionBytes == script) {
          val bits = if (idx == 0) getVar[Coll[GroupElement]](5).getOrElse(Coll[GroupElement]()) else points
          if (out.R5[GroupElement].isDefined) {
            cred && range64((bits, out.R5[GroupElement].get))
          } else sigmaProp(false)
        } else cred
        if (idx != 0) ownProof else {
          val delta = getVar[GroupElement](2)
          val valid = ins.forall({ (b: Box) =>
            b.tokens == token && hasShape(b) &&
            b.R7[Coll[Long]].get(0) > HEIGHT.toLong
          })
          if (!valid || !delta.isDefined || authCount(INPUTS) != k.toLong) sigmaProp(false) else {
            val ids = ins.indices
            val tags = ins.map({ (b: Box) => b.R4[Coll[Byte]].get })
            val debtors = tags.map({ (t: Coll[Byte]) => t.slice(0, 33) })
            val bills = ins.map({ (b: Box) => b.R6[Coll[Byte]].get.slice(0, 32) })
            // First occurrence must be this very edge. Check only the bill ID prefix.
            val edges = ids.forall({ (i: Int) =>
              val b = ins(i)
              val o = outs(i)
              val info = b.R7[Coll[Long]].get
              tags(i).slice(33, 66) == debtors((i + 1) % k) &&
              debtors.indexOf(debtors(i), 0) == i && bills.indexOf(bills(i), 0) == i &&
              o.value >= b.value && (if (o.propositionBytes == script) {
                o.value >= info(1) && o.tokens == token &&
                o.R4[Coll[Byte]] == b.R4[Coll[Byte]] &&
                o.R5[GroupElement].isDefined &&
                o.R6[Coll[Byte]] == b.R6[Coll[Byte]] &&
                o.R7[Coll[Long]].getOrElse(Coll[Long]()) == info.updated(2, info(2) + 1L) &&
                o.R8[Coll[Byte]] == b.R8[Coll[Byte]]
              } else {
                o.tokens.size == 0 && blake2b256(o.propositionBytes) == b.R8[Coll[Byte]].get.slice(0, 32)
              })
            })
            val survivors = outs.filter({ (b: Box) => b.propositionBytes == script }).size
            if (!edges || authCount(OUTPUTS) != survivors.toLong) sigmaProp(false) else {
              // Derive every required DLog from the same delta. An explicit legacy
              // vector is accepted only if it matches all K derived points exactly.
              val minusDelta = delta.get.negate
              val drs = ids.map({ (i: Int) =>
                val rest = ins(i).R5[GroupElement].get.multiply(minusDelta)
                val o = outs(i)
                if (o.propositionBytes == script) rest.multiply(o.R5[GroupElement].get.negate) else rest
              })
              if (getVar[Coll[GroupElement]](3).getOrElse(drs) == drs) {
                val edgeProof = drs.fold(sigmaProp(true), { (a: SigmaProp, p: GroupElement) => a && proveDlog(p) })
                val minFloor = ins.fold(1000L, { (m: Long, b: Box) =>
                  val f = b.R7[Coll[Long]].get(3)
                  if (f > m) f else m
                })
                range64((points, delta.get.multiply(negH.exp(minFloor.toBigInt)))) && ownProof && edgeProof
              } else sigmaProp(false)
            }
          }
        }
      }
    } else if (action == 1.toByte && k == 1 && INPUTS(0).id == SELF.id && OUTPUTS.size >= 1 && authCount(OUTPUTS) == 0L) {
      val deb = proveDlog(decodePoint(tagsSelf.slice(0, 33)))
      val out = OUTPUTS(0)
      val ret = SELF.R8[Coll[Byte]].get
      val maturity = SELF.R7[Coll[Long]].get(0)
      val dest = blake2b256(out.propositionBytes)
      val funded = out.value >= SELF.value && out.tokens.size == 0
      val claim = funded && HEIGHT.toLong >= maturity && dest == ret.slice(ret.size - 32, ret.size)
      val rescue = funded && ret.size == 64 && HEIGHT.toLong - 2160L >= maturity && dest == ret.slice(0, 32)
      if (claim) { if (rescue) deb || cred else cred }
      else if (rescue) deb else deb && cred
    } else sigmaProp(false)
  }
}
