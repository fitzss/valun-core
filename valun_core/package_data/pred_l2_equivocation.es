{
  // Predicate 4: Optimistic L2 Clearing Rollup Equivocation Fraud Proof (Canonical JSON v2).
  // Two conflicting 2-of-3 FROST signed `valun-tee-state-receipt/2:{...}` receipts sharing an
  // identical canonical JSON prefix with distinct 66-hex `state_root_hex` values (V110-WA-LOW-01).
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = l2QuorumPk33 || vnftTagHash32 || slashCap8 (73B), R7 = payout.
  //   where vnftTagHash32 = blake2b256(',"l1_vault_nft_id":"' ++ lowercase_hex(vaultNft32) ++ '",').
  // var(0) = vnftOff(2B BE) || prefixLen(2B BE) || sharedPrefix(prefixLen B) ||
  //          rootHexA(66B) || sigA(65B) || rootHexB(66B) || sigB(65B).
  // Frame digest = blake2b256('valun-tee-state-receipt/2:{' ++ ',"state_root_hex":"').
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val raw = getVar[Coll[Byte]](0).get
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    wid.size == 32 && subj.size == 73 &&
    (subj(0) == 2.toByte || subj(0) == 3.toByte) &&
    raw.size >= 396 && payout >= 100000L
  if (baseOk) {
    val z6 = fromBase16("000000000000")
    val vnftOff = byteArrayToLong(z6 ++ raw.slice(0, 2)).toInt
    val prefixLen = byteArrayToLong(z6 ++ raw.slice(2, 4)).toInt
    val offA = 4 + prefixLen
    val lensOk = prefixLen >= 130 && prefixLen <= 2048 && raw.size == offA + 262 &&
      vnftOff >= 28 && vnftOff + 85 <= prefixLen - 19
    if (lensOk) {
      val secpD = byteArrayToBigInt(fromBase16("014551231950b75fc4402da1732fc9bebf"))
      val qBytes = subj.slice(0, 33)
      val qPk = decodePoint(qBytes)
      val slashCap = byteArrayToLong(subj.slice(65, 73))
      val pfx = raw.slice(4, offA)
      val offB = offA + 131
      val jsonOk =
        blake2b256(pfx.slice(0, 27) ++ pfx.slice(prefixLen - 19, prefixLen)) ==
          fromBase16("49b934839cf93c4a748f2c07f4d05c4f193daffdb3646189c011dd0f691d8f8c") &&
        blake2b256(pfx.slice(vnftOff - 1, vnftOff + 85)) == subj.slice(33, 65) &&
        raw.slice(offA, offA + 66) != raw.slice(offB, offB + 66)
      val bothSigned = qPk.getEncoded(0) != 0.toByte &&
        slashCap >= payout && slashCap <= 99000000000000000L && jsonOk &&
        Coll(offA, offB).forall({ (off: Int) =>
          val rt = raw.slice(off, off + 66)
          val msg = pfx ++ rt ++ fromBase16("227d")
          val aB = raw.slice(off + 66, off + 99)
          val zB = raw.slice(off + 99, off + 131)
          val sOk = aB(0) == 2.toByte || aB(0) == 3.toByte
          val aPt = if (sOk) decodePoint(aB) else groupGenerator
          val eB = blake2b256(aB ++ msg ++ qBytes)
          val zS = byteArrayToBigInt(zB)
          val zR = if (zB(0) < 0.toByte) zS + secpD else zS
          val zOk = if (zB(0) < 0.toByte) zR < 0L.toBigInt else zR > 0L.toBigInt
          val eS = byteArrayToBigInt(eB)
          val eR = if (eB(0) < 0.toByte) eS + secpD else eS
          val eOk = eR != 0L.toBigInt
          val lhs = if (!zOk) groupGenerator else if (zR < 0L.toBigInt) groupGenerator.exp(-zR).negate else groupGenerator.exp(zR)
          val ePt = if (!eOk) groupGenerator else if (eR < 0L.toBigInt) qPk.exp(-eR).negate else qPk.exp(eR)
          rt.forall({ (b: Byte) => b >= 48.toByte && b <= 102.toByte && b != 92.toByte }) &&
            sOk && aPt.getEncoded(0) != 0.toByte && zOk && eOk &&
            lhs == aPt.multiply(ePt)
        })
      sigmaProp(bothSigned)
    } else sigmaProp(false)
  } else sigmaProp(false)
}
