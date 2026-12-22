{
  // Predicate 2: Oracle-Free Bitcoin Settlement Non-Delivery via v14_bitcoin_header_relay.es.
  // Pins BOTH dataInputs(0) (v14_bitcoin_header_relay.es) and dataInputs(1) (v14_btc_settled_real_bill.es)
  // so settled P2PK debtor boxes retaining (beaconId, 1L) or fake relay boxes are rejected on-chain (V110-WA-CRIT-01).
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = relayNft32 || beaconId32 || deadlineH8 || minConfs8 || maxLoss8 (88B), R7 = payout.
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val avlProof = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    CONTEXT.dataInputs.size == 2 && wid.size == 32 && subj.size == 88 && payout >= 100000L
  if (baseOk) {
    val relay = CONTEXT.dataInputs(0)
    val beacon = CONTEXT.dataInputs(1)
    val relayNft = subj.slice(0, 32)
    val beaconId = subj.slice(32, 64)
    val deadlineH = byteArrayToLong(subj.slice(64, 72))
    val minConfs = byteArrayToLong(subj.slice(72, 80))
    val maxLoss = byteArrayToLong(subj.slice(80, 88))
    val meta = relay.R5[Coll[Long]].getOrElse(Coll[Long]())
    val tipWork = relay.R7[BigInt].getOrElse(0L.toBigInt)
    val relayShape =
      blake2b256(relay.propositionBytes) == fromBase16("75cea12a06ae01afeb925d3c5376a3922e1bc0d35a890ee4891834e92bc42abc") &&
      blake2b256(beacon.propositionBytes) == fromBase16("9e4b6f782027a153354f4a7ac1c8d72745e73234691c1c58869f66c298f646bc") &&
      relay.tokens.size == 1 && relay.tokens(0) == (relayNft, 1L) &&
      beacon.tokens.size >= 1 && beacon.tokens(0) == (beaconId, 1L) &&
      beacon.R5[Coll[Long]].isDefined &&
      beacon.R8[Coll[Byte]].getOrElse(Coll[Byte]()) == relayNft &&
      meta.size == 3 && deadlineH > 0L && deadlineH <= 100000000L &&
      minConfs >= 6L && minConfs <= 52560L && meta(0) >= deadlineH + minConfs &&
      maxLoss >= payout && maxLoss <= 99000000000000000L && relay.R8[AvlTree].isDefined
    if (relayShape) {
      val recOpt = relay.R8[AvlTree].get.get(longToByteArray(deadlineH + 1L), avlProof)
      val rec = recOpt.getOrElse(Coll[Byte]())
      val recOk = recOpt.isDefined && (rec.size == 108 || rec.size == 96) && rec(64) >= 0.toByte
      val blockWork = if (recOk) byteArrayToBigInt(rec.slice(64, 96)) else 0L.toBigInt
      sigmaProp(recOk && blockWork > 0L.toBigInt && tipWork >= blockWork)
    } else sigmaProp(false)
  } else sigmaProp(false)
}
