{
  // Predicate 5: zkTLS Proxy-Mode Web2 SaaS Spend-Cap & Bank-Wire Non-Delivery Surety.
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = zktlsQuorumPk33 || domainPin32 || policyId16 || minTlsTs8 || maxTlsTs8 || targetAmt8 || mode1 (106B),
  // R7 = payout. var(0) = obsDomain32 || transcriptCommit32 || tlsTs8 || obsAmt8 || frostSig65 (145B).
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val att = getVar[Coll[Byte]](0).get
  val lim = 99000000000000000L
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    wid.size == 32 && subj.size == 106 && att.size == 145 &&
    (subj(0) == 2.toByte || subj(0) == 3.toByte) && payout >= 100000L
  if (baseOk) {
    val secpD = byteArrayToBigInt(fromBase16("014551231950b75fc4402da1732fc9bebf"))
    val qBytes = subj.slice(0, 33)
    val qPk = decodePoint(qBytes)
    val domainPin = subj.slice(33, 65)
    val minTs = byteArrayToLong(subj.slice(81, 89))
    val maxTs = byteArrayToLong(subj.slice(89, 97))
    val target = byteArrayToLong(subj.slice(97, 105))
    val mode = subj(105)
    val tlsTs = byteArrayToLong(att.slice(64, 72))
    val obsAmt = byteArrayToLong(att.slice(72, 80))
    val sig = att.slice(80, 145)
    val sOk = sig(0) == 2.toByte || sig(0) == 3.toByte
    val aPt = if (sOk) decodePoint(sig.slice(0, 33)) else groupGenerator
    val msg = blake2b256(fromBase16("7a6b746c732f313a") ++ vnft ++ wid ++ subj.slice(65, 106) ++ att.slice(0, 80))
    val eB = blake2b256(sig.slice(0, 33) ++ msg ++ qBytes)
    val zS = byteArrayToBigInt(sig.slice(33, 65))
    val zR = if (sig(33) < 0.toByte) zS + secpD else zS
    val zOk = if (sig(33) < 0.toByte) zR < 0L.toBigInt else zR > 0L.toBigInt
    val eS = byteArrayToBigInt(eB)
    val eR = if (eB(0) < 0.toByte) eS + secpD else eS
    val eOk = eR != 0L.toBigInt
    val lhs = if (!zOk) groupGenerator else if (zR < 0L.toBigInt) groupGenerator.exp(-zR).negate else groupGenerator.exp(zR)
    val ePt = if (!eOk) groupGenerator else if (eR < 0L.toBigInt) qPk.exp(-eR).negate else qPk.exp(eR)
    val boundsOk = minTs > 0L && maxTs >= minTs && tlsTs >= minTs && tlsTs <= maxTs &&
      target >= 0L && target <= lim && obsAmt >= 0L && obsAmt <= lim
    val delta = if (!boundsOk) 0L else if (mode == 1.toByte) obsAmt - target else if (mode == 2.toByte) target - obsAmt else 0L
    val nonZero = Coll(domainPin, subj.slice(65, 81), att.slice(32, 64)).forall({ (x: Coll[Byte]) =>
      x.exists({ (b: Byte) => b != 0.toByte })
    })
    val verified = qPk.getEncoded(0) != 0.toByte && nonZero &&
      att.slice(0, 32) == domainPin && boundsOk &&
      delta >= payout && sOk && aPt.getEncoded(0) != 0.toByte && zOk && eOk &&
      lhs == aPt.multiply(ePt)
    sigmaProp(verified)
  } else sigmaProp(false)
}
