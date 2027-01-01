{
  // Predicate 6: Bitcoin Ark 0-Conf VTXO & BitVM2 Pre-Confirmation Operator Equivocation Surety.
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = operatorPk33 || protoMode1 || roundOrGraphId8 || slotId32 || slashCap8 (82B),
  // R7 = payout. var(0) = 2 * 105B (claim40 [destOrStateHash32 || amt8] || schnorrSig65) = 210B.
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val raw = getVar[Coll[Byte]](0).get
  val lim = 99000000000000000L
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    wid.size == 32 && subj.size == 82 && raw.size == 210 &&
    (subj(0) == 2.toByte || subj(0) == 3.toByte) &&
    payout >= 100000L && payout <= lim
  if (baseOk) {
    val secpD = byteArrayToBigInt(fromBase16("014551231950b75fc4402da1732fc9bebf"))
    val opBytes = subj.slice(0, 33)
    val opPk = decodePoint(opBytes)
    val protoMode = subj(33)
    val roundId = byteArrayToLong(subj.slice(34, 42))
    val slotId = subj.slice(42, 74)
    val slashCap = byteArrayToLong(subj.slice(74, 82))
    val hdr = fromBase16("76616c756e2d6274632d6c322d65717569762f313a") ++ vnft ++ subj.slice(33, 82)
    val claimA = raw.slice(0, 40)
    val claimB = raw.slice(105, 145)
    val amtA = byteArrayToLong(claimA.slice(32, 40))
    val amtB = byteArrayToLong(claimB.slice(32, 40))
    val maxAmt = if (amtA > amtB) amtA else amtB
    val bothSigned = opPk.getEncoded(0) != 0.toByte &&
      (protoMode == 1.toByte || protoMode == 2.toByte) &&
      roundId >= 0L && slotId.exists({ (b: Byte) => b != 0.toByte }) &&
      amtA > 0L && amtA <= lim && amtB > 0L && amtB <= lim &&
      slashCap >= payout && slashCap <= lim && payout <= maxAmt &&
      claimA != claimB &&
      Coll(0, 105).forall({ (off: Int) =>
        val msg = blake2b256(hdr ++ raw.slice(off, off + 40))
        val sig = raw.slice(off + 40, off + 105)
        val sOk = sig(0) == 2.toByte || sig(0) == 3.toByte
        val aPt = if (sOk) decodePoint(sig.slice(0, 33)) else groupGenerator
        val eB = blake2b256(sig.slice(0, 33) ++ msg ++ opBytes)
        val zS = byteArrayToBigInt(sig.slice(33, 65))
        val zR = if (sig(33) < 0.toByte) zS + secpD else zS
        val zOk = if (sig(33) < 0.toByte) zR < 0L.toBigInt else zR > 0L.toBigInt
        val eS = byteArrayToBigInt(eB)
        val eR = if (eB(0) < 0.toByte) eS + secpD else eS
        val eOk = eR != 0L.toBigInt
        val lhs = if (!zOk) groupGenerator else if (zR < 0L.toBigInt) groupGenerator.exp(-zR).negate else groupGenerator.exp(zR)
        val ePt = if (!eOk) groupGenerator else if (eR < 0L.toBigInt) opPk.exp(-eR).negate else opPk.exp(eR)
        sOk && aPt.getEncoded(0) != 0.toByte && zOk && eOk &&
          lhs == aPt.multiply(ePt)
      })
    sigmaProp(bothSigned)
  } else sigmaProp(false)
}
