{
  // A, module, B, A's bill, B's bill, fee sponsor. Pads return to the cross-holders.
  if (INPUTS.size == 6 && OUTPUTS.size == 6) {
    val a = INPUTS(0)
    val b = INPUTS(2)
    // A frozen pool has a scalar R4. Keep all typed reads inside this branch.
    if (b.propositionBytes == a.propositionBytes) {
      val fee = OUTPUTS(5)
      val moduleOk = getVar[Byte](0).getOrElse((-1).toByte) == 2.toByte &&
        INPUTS(1).id == SELF.id &&
        Coll(SELF, OUTPUTS(1)).forall({ (m: Box) =>
          // Three bytes for value, one each for token count and register count.
          val ch = m.creationInfo._1
          val width = 1 + Coll(128,16384,2097152,268435456).filter({ (z: Int) => z <= ch }).size
          m.value == 2000000L && m.tokens.size == 0 &&
          m.propositionBytes == SELF.propositionBytes &&
          m.bytesWithoutRef.size == SELF.propositionBytes.size + width + 5
        }) &&
        blake2b256(SELF.propositionBytes) == a.R7[Coll[Byte]].get.slice(64,96) &&
        fee.tokens.size == 0 && fee.value == 1000000L &&
        blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
      val fund = INPUTS(5)
      val signedFund = fund.tokens.size == 0 && fund.propositionBytes.size == 36 &&
        fund.propositionBytes.slice(0,3) == fromBase16("0008cd")
      val x = INPUTS(3)
      val y = INPUTS(4)
      val ha = a.R4[Coll[GroupElement]].get(1)
      val hb = b.R4[Coll[GroupElement]].get(1)
      val h = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
      val u = getVar[Long](1).get
      val v = getVar[Long](2).get
      val rx = getVar[GroupElement](3).get
      val ry = getVar[GroupElement](4).get
      val paired = moduleOk && signedFund && fund.value == fee.value &&
        b.R7[Coll[Byte]] == a.R7[Coll[Byte]] &&
        b.R8[Coll[Byte]] == a.R8[Coll[Byte]] && b.R9[Coll[Byte]] == a.R9[Coll[Byte]] &&
        a.tokens(0)._1 != b.tokens(0)._1 && a.tokens(1)._1 != b.tokens(1)._1 &&
        a.tokens(0)._1 != b.tokens(1)._1 && b.tokens(0)._1 != a.tokens(1)._1 &&
        ha != hb && x.R5[GroupElement].get == hb && y.R5[GroupElement].get == ha &&
        u > 0L && v > 0L && u <= 1677721500000L && v <= 1677721500000L &&
        u % 100000L == 0L && v % 100000L == 0L &&
        x.R6[GroupElement].get == h.exp(u.toBigInt).multiply(rx) &&
        y.R6[GroupElement].get == h.exp(v.toBigInt).multiply(ry)
      val legs = Coll(0,2).forall({ (i: Int) =>
        val bank = INPUTS(i)
        val m = bank.R5[Coll[Long]].get
        val note = INPUTS(3 + i/2)
        val out = OUTPUTS(i)
        val ret = OUTPUTS(3 + i/2)
        val net = if (i == 0) v-u else u-v
        bank.tokens.size == 2 && bank.tokens(0)._2 == 1L &&
        bank.tokens(0)._1 != bank.tokens(1)._1 &&
        m(2) > 0L && m(2) <= 32L && m(0) >= 2000000L &&
        HEIGHT.toLong >= m(1) && HEIGHT.toLong < m(1) + 2160L &&
        note.R4[Long].get == m(1) && note.R8[Coll[Byte]].get == bank.tokens(0)._1 &&
        blake2b256(note.propositionBytes) == bank.R8[Coll[Byte]].get &&
        note.tokens.size == 1 && note.tokens(0)._1 == bank.tokens(1)._1 && note.tokens(0)._2 == 1L &&
        out.value == bank.value + net && out.value >= m(0) && out.value <= 99000000000000000L &&
        (net >= 0L || out.value - m(0) >= (m(2)-1L)*1677721500000L) &&
        out.propositionBytes == bank.propositionBytes && out.tokens.size == 2 &&
        out.tokens(0) == bank.tokens(0) && out.tokens(1)._1 == bank.tokens(1)._1 &&
        out.tokens(1)._2 == bank.tokens(1)._2 + 1L &&
        out.R4[Coll[GroupElement]] == bank.R4[Coll[GroupElement]] &&
        out.R5[Coll[Long]].get == Coll(m(0),m(1),m(2)-1L,m(3),m(4),m(5)) &&
        out.R6[GroupElement].get.multiply(note.R6[GroupElement].get) == bank.R6[GroupElement].get &&
        out.R7[Coll[Byte]] == bank.R7[Coll[Byte]] && out.R8[Coll[Byte]] == bank.R8[Coll[Byte]] &&
        out.R9[Coll[Byte]] == bank.R9[Coll[Byte]] &&
        ret.value == note.value && ret.tokens.size == 0 &&
        ret.propositionBytes == proveDlog(note.R5[GroupElement].get).propBytes
      })
      sigmaProp(paired && legs) && proveDlog(rx) && proveDlog(ry) && proveDlog(ha) && proveDlog(hb)
    } else sigmaProp(false)
  } else sigmaProp(false)
}
