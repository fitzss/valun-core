{
  // Predicate 4: Optimistic L2 Clearing Rollup Equivocation Fraud Proof.
  // Two conflicting 2-of-3 FROST signed "valun-tee-state-receipt/2:" state roots at identical seqHeight.
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = l2QuorumPk33 || l2Epoch8 || seqHeight8 || slashCap8 (57B), R7 = payout.
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val raw = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    wid.size == 32 && subj.size == 57 &&
    (subj(0) == 2.toByte || subj(0) == 3.toByte) &&
    raw.size == 260 && payout >= 100000L
  if (baseOk) {
    val qBytes = subj.slice(0, 33)
    val qPk = decodePoint(qBytes)
    val l2Epoch = byteArrayToLong(subj.slice(33, 41))
    val seqH = byteArrayToLong(subj.slice(41, 49))
    val slashCap = byteArrayToLong(subj.slice(49, 57))
    val hdr = fromBase16("76616c756e2d7465652d73746174652d726563656970742f323a") ++ vnft ++ subj.slice(33, 49)
    val rootA = raw.slice(0, 33)
    val rootB = raw.slice(130, 163)
    val bothSigned = qPk.getEncoded(0) != 0.toByte && l2Epoch >= 0L && seqH >= 0L &&
      slashCap >= payout && slashCap <= 99000000000000000L && rootA != rootB &&
      Coll(0, 130).forall({ (off: Int) =>
        val msg = hdr ++ raw.slice(off, off + 65)
        val sig = raw.slice(off + 65, off + 130)
        val sOk = (sig(0) == 2.toByte || sig(0) == 3.toByte) && sig(33) >= 0.toByte
        val aPt = if (sOk) decodePoint(sig.slice(0, 33)) else groupGenerator
        val eB = blake2b256(sig.slice(0, 33) ++ msg ++ qBytes)
        val zI = if (sOk) byteArrayToBigInt(sig.slice(33, 65)) else 0L.toBigInt
        val eI = byteArrayToBigInt(eB)
        sOk && aPt.getEncoded(0) != 0.toByte && eB(0) >= 0.toByte &&
          zI > 0L.toBigInt && eI > 0L.toBigInt &&
          groupGenerator.exp(zI) == aPt.multiply(qPk.exp(eI))
      })
    sigmaProp(bothSigned)
  } else sigmaProp(false)
}
