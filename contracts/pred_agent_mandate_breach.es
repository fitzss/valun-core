{
  // Predicate 1: AI Agent Hardware-Bridged Mandate Breach (AP2 / x402 / MPP).
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = agentPk33 || mandateId16 || spendCap8 (57B), R7 = payout.
  // var(0) = k * 81B (merch16 || sig65), var(1) = Coll[Long] seqs (k), var(2) = Coll[Long] amts (k), k in 2..4.
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val raw = getVar[Coll[Byte]](0).get
  val seqs = getVar[Coll[Long]](1).get
  val amts = getVar[Coll[Long]](2).get
  val k = seqs.size
  val lim = 9900000000000000L
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    wid.size == 32 && subj.size == 57 &&
    (subj(0) == 2.toByte || subj(0) == 3.toByte) &&
    k >= 2 && k <= 4 && amts.size == k && raw.size == k * 81 && payout >= 100000L
  if (baseOk) {
    val secpD = byteArrayToBigInt(fromBase16("014551231950b75fc4402da1732fc9bebf"))
    val agentBytes = subj.slice(0, 33)
    val agentPk = decodePoint(agentBytes)
    val cap = byteArrayToLong(subj.slice(49, 57))
    val prefix = Coll(1.toByte) ++ vnft ++ subj.slice(0, 49)
    val sigsOk = agentPk.getEncoded(0) != 0.toByte && cap >= 0L && cap <= lim * 10L &&
      seqs.indices.forall({ (i: Int) =>
        val rec = raw.slice(i * 81, i * 81 + 81)
        val sig = rec.slice(16, 81)
        val sOk = sig(0) == 2.toByte || sig(0) == 3.toByte
        val aPt = if (sOk) decodePoint(sig.slice(0, 33)) else groupGenerator
        val m = blake2b256(prefix ++ longToByteArray(seqs(i)) ++ longToByteArray(amts(i)) ++ rec.slice(0, 16))
        val eB = blake2b256(sig.slice(0, 33) ++ m ++ agentBytes)
        val zS = byteArrayToBigInt(sig.slice(33, 65))
        val zR = if (sig(33) < 0.toByte) zS + secpD else zS
        val zOk = if (sig(33) < 0.toByte) zR < 0L.toBigInt else zR > 0L.toBigInt
        val eS = byteArrayToBigInt(eB)
        val eR = if (eB(0) < 0.toByte) eS + secpD else eS
        val eOk = eR != 0L.toBigInt
        val lhs = if (!zOk) groupGenerator else if (zR < 0L.toBigInt) groupGenerator.exp(-zR).negate else groupGenerator.exp(zR)
        val ePt = if (!eOk) groupGenerator else if (eR < 0L.toBigInt) agentPk.exp(-eR).negate else agentPk.exp(eR)
        seqs(i) >= 0L && amts(i) > 0L && amts(i) <= lim && sOk &&
          aPt.getEncoded(0) != 0.toByte && zOk && eOk &&
          lhs == aPt.multiply(ePt)
      })
    val total = amts.fold(0L, { (acc: Long, x: Long) => acc + x })
    val asc = seqs.indices.forall({ (i: Int) => i == 0 || seqs(i - 1) < seqs(i) })
    val capBreach = asc && total > cap && payout <= total - cap
    val maxPair = if (amts(0) > amts(1)) amts(0) else amts(1)
    val equivBreach = k == 2 && seqs(0) == seqs(1) &&
      (amts(0) != amts(1) || raw.slice(0, 16) != raw.slice(81, 97)) && payout <= maxPair
    sigmaProp(sigsOk && (capBreach || equivBreach))
  } else sigmaProp(false)
}
