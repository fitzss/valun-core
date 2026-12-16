{
  // The participants authenticate R8 and R9 against the agreed funding transcript.
  val a = getVar[Byte](0).getOrElse((-1).toByte)
  val ks = SELF.R4[Coll[Byte]].get
  val refund = SELF.R5[GroupElement].get
  val expiry = SELF.R6[Int].get
  val targets = SELF.R7[Coll[Byte]].get
  if (INPUTS.size == 2 && OUTPUTS.size == 2 && CONTEXT.dataInputs.size == 0 &&
      ks.size == 66 && targets.size == 64 && expiry > 0 &&
      SELF.R8[Coll[Byte]].get.size == 32 && SELF.R9[Coll[Byte]].get.size == 32) {
    val s = INPUTS(1)
    val pay = OUTPUTS(0)
    val fee = OUTPUTS(1)
    val dest = blake2b256(pay.propositionBytes)
    val good = INPUTS(0).id == SELF.id && s.tokens.size == 0 &&
      s.propositionBytes.size == 36 && s.propositionBytes.slice(0,3) == fromBase16("0008cd") &&
      s.value == 1000000L && fee.value == s.value && fee.tokens.size == 0 &&
      blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375") &&
      pay.value == SELF.value && pay.tokens == SELF.tokens
    if (a == 0.toByte && HEIGHT < expiry) {
      val p = decodePoint(ks.slice(0,33))
      val q = decodePoint(ks.slice(33,66))
      sigmaProp(good && dest == targets.slice(0,32) && p != q &&
        p.getEncoded == ks.slice(0,33) && q.getEncoded == ks.slice(33,66) &&
        ks(0) != 0.toByte && ks(33) != 0.toByte) && proveDlog(p) && proveDlog(q)
    } else {
      sigmaProp(good && a == 1.toByte && HEIGHT >= expiry &&
        dest == targets.slice(32,64)) && proveDlog(refund)
    }
  } else sigmaProp(false)
}
