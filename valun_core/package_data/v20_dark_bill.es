{
  // R4 maturity, R5 owner, R6 C, R7 ephemeral point, R8 NFT, R9 encrypted envelope.
  // Updated kernel pin for 5-slot v20_microkernel_vault.es (R7 = 160B with Sidecar Slots 3 & 4).
  val kernel = fromBase16("2cf0f225e4833198fcc4074f3d734f87c52fb4030b017d0bbd4a69dab0e83fbe")
  val pool = fromBase16("f864a0aa685889f5fd0fc41830dd01f12f5c941e101ace83d05cc2aca21c8ca9")
  val act = getVar[Byte](0).getOrElse((-1).toByte)
  val maturity = SELF.R4[Long].get
  val pk = SELF.R5[GroupElement].get
  val nft = SELF.R8[Coll[Byte]].get
  val pair = act == 2.toByte
  val reg = act == 3.toByte
  val bank = if (pair && INPUTS(4).id == SELF.id) INPUTS(2) else INPUTS(0)
  val h = HEIGHT.toLong
  val common = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L && SELF.value == 2000000L &&
    bank.tokens(0)._1 == nft && bank.tokens(0)._2 == 1L && bank.tokens(1)._1 == SELF.tokens(0)._1 &&
    maturity > 0L && maturity <= 2147474287L
  if (pair) {
    val ok = common && INPUTS.size == 6 && OUTPUTS.size == 6 &&
      (INPUTS(3).id == SELF.id || INPUTS(4).id == SELF.id) &&
      h >= maturity && h < maturity + 2160L &&
      blake2b256(bank.propositionBytes) == kernel && bank.R5[Coll[Long]].get(1) == maturity &&
      blake2b256(INPUTS(1).propositionBytes) == bank.R7[Coll[Byte]].get.slice(64,96)
    sigmaProp(ok) && proveDlog(pk)
  } else if (reg || act == 0.toByte) {
    val r = getVar[GroupElement](1).getOrElse(groupGenerator)
    val v = getVar[Long](2).getOrElse(0L)
    val base = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
    val opened = common && getVar[GroupElement](1).isDefined &&
      v > 0L && v <= 1677721500000L && v % 100000L == 0L &&
      SELF.R6[GroupElement].get == base.exp(v.toBigInt).multiply(r)
    val out = OUTPUTS(0)
    val route = if (reg && INPUTS.size == 2 && OUTPUTS.size == 2) {
      val faces = out.R8[Coll[Long]].get
      INPUTS(1).id == SELF.id && h >= maturity + 2160L &&
        blake2b256(bank.propositionBytes) == pool && out.propositionBytes == bank.propositionBytes &&
        faces.size > 0 && faces(faces.size-1) == v
    } else if (act == 0.toByte && INPUTS.size == 3 && OUTPUTS.size == 4) {
      INPUTS(2).id == SELF.id && h < maturity + 2160L &&
        blake2b256(bank.propositionBytes) == kernel && bank.R5[Coll[Long]].get(1) == maturity &&
        blake2b256(INPUTS(1).propositionBytes) == bank.R7[Coll[Byte]].get.slice(0,32) &&
        bank.value - out.value == v && OUTPUTS(2).value == v + 1000000L &&
        OUTPUTS(2).propositionBytes == proveDlog(pk).propBytes
    } else false
    sigmaProp(opened && route) && proveDlog(pk) && proveDlog(r)
  } else sigmaProp(false)
}
