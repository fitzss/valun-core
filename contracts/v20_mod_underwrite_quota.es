{
  // Dispatch 0. A tokenless P2PK input funds issuance. A bill selects redemption.
  if (INPUTS.size == 3 && OUTPUTS.size >= 4 && OUTPUTS.size <= 11) {
  val a = INPUTS(0)
  val mod = OUTPUTS(1)
  val fee = OUTPUTS(OUTPUTS.size-1)
  val ch = mod.creationInfo._1
  val heightBytes = 1 + Coll(128,16384,2097152,268435456).filter({ (z: Int) => z <= ch }).size
  val moduleOk = getVar[Byte](0).getOrElse((-1).toByte) == 0.toByte &&
    INPUTS(1).id == SELF.id && SELF.tokens.size == 0 && SELF.value == 2000000L &&
    mod.propositionBytes == SELF.propositionBytes && mod.value == SELF.value && mod.tokens.size == 0 &&
    mod.bytesWithoutRef.size == SELF.propositionBytes.size + heightBytes + 5 &&
    blake2b256(SELF.propositionBytes) == a.R7[Coll[Byte]].get.slice(0,32) &&
    fee.tokens.size == 0 && fee.value == 1000000L &&
    blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val fund = INPUTS(2)
  val signedFund = fund.tokens.size == 0 && fund.propositionBytes.size == 36 &&
    fund.propositionBytes.slice(0,3) == fromBase16("0008cd")
    val out = OUTPUTS(0)
    val m = a.R5[Coll[Long]].get
    val hot = a.R4[Coll[GroupElement]].get(1)
    val c = a.R6[GroupElement].get
    val next = out.R6[GroupElement].get
    val auth = a.tokens(1)
    val now = HEIGHT.toLong
    val base = moduleOk && now < m(1) + 2160L && m(2) >= 0L && m(2) <= 32L &&
      m(0) >= 2000000L && out.value >= m(0) && out.value <= 99000000000000000L &&
      out.propositionBytes == a.propositionBytes && out.tokens.size == 2 &&
      out.tokens(0) == a.tokens(0) && out.tokens(1)._1 == auth._1 &&
      out.R4[Coll[GroupElement]] == a.R4[Coll[GroupElement]] &&
      out.R7[Coll[Byte]] == a.R7[Coll[Byte]] && out.R8[Coll[Byte]] == a.R8[Coll[Byte]] &&
      out.R9[Coll[Byte]] == a.R9[Coll[Byte]]
    val unit = decodePoint(fromBase16("0269419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))
    val neg = decodePoint(fromBase16("0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))
    if (signedFund) {
      // Each issue starts a fresh cooldown. A partial batch cannot straddle a reset.
      val reset = m(4) == 0L || now >= m(3) + 720L
      val chunk = OUTPUTS.slice(2,OUTPUTS.size-1)
      val k = chunk.size.toLong
      val gross = (if (reset) 0L else m(4)) + k
      val bits = getVar[Coll[GroupElement]](3).getOrElse(Coll[GroupElement]())
      val rho = getVar[GroupElement](4).get
      val ranged = if (bits.size == 24 * chunk.size) {
        chunk.indices.forall({ (i: Int) =>
          val b = chunk(i)
          val d = bits.slice(i*24, i*24+24)
          val low = d.slice(2,24).fold(d(1), { (acc: GroupElement, p: GroupElement) =>
            acc.multiply(acc).multiply(p)
          })
          val recon = low.multiply(d(0).exp(8388607L.toBigInt)).multiply(unit).multiply(rho)
          b.value == 2000000L && b.tokens.size == 1 &&
          b.tokens(0)._1 == auth._1 && b.tokens(0)._2 == 1L &&
          blake2b256(b.propositionBytes) == a.R8[Coll[Byte]].get &&
          b.R4[Long].get == m(1) && b.R5[GroupElement].get.getEncoded(0) != 0.toByte &&
          b.R6[GroupElement].get == recon && b.R7[GroupElement].isDefined &&
          b.R8[Coll[Byte]].get == a.tokens(0)._1 && b.R9[Coll[Byte]].get.size == 72
        })
      } else false
      val ok = base && now < m(1) && m(3) >= 0L && now >= m(3) && m(4) >= 0L && m(4) <= m(5) &&
        m(5) > 0L && m(5) <= 32L && gross <= m(5) && m(2) + k <= 32L &&
        out.R5[Coll[Long]].get == Coll(m(0),m(1),m(2)+k,now,gross,m(5)) &&
        out.value == a.value && fund.value == 2000000L*k + fee.value &&
        out.tokens(1)._2 == auth._2 - k && ranged &&
        next == chunk.fold(c, { (acc: GroupElement, b: Box) => acc.multiply(b.R6[GroupElement].get) })
      if (ok) {
        val digits = bits.fold(sigmaProp(true), { (z: SigmaProp, p: GroupElement) =>
          z && (proveDlog(p) || proveDlog(p.multiply(neg)))
        })
        digits && proveDlog(rho) && proveDlog(hot)
      } else sigmaProp(false)
    } else {
      val pay = OUTPUTS(2)
      val face = a.value - out.value
      val free = out.value - m(0)
      val bigOk = free >= (m(2)-1L)*1677721500000L
      val ok = base && OUTPUTS.size == 4 && m(2) > 0L &&
        blake2b256(fund.propositionBytes) == a.R8[Coll[Byte]].get &&
        fund.R8[Coll[Byte]].get == a.tokens(0)._1 && fund.R4[Long].get == m(1) &&
        fund.tokens.size == 1 && fund.tokens(0)._1 == auth._1 && fund.tokens(0)._2 == 1L &&
        face > 0L && face <= 1677721500000L &&
        pay.propositionBytes == proveDlog(fund.R5[GroupElement].get).propBytes &&
        pay.tokens.size == 0 && pay.value == face + 1000000L &&
        out.R5[Coll[Long]].get == Coll(m(0),m(1),m(2)-1L,m(3),m(4),m(5)) &&
        out.tokens(1)._2 == auth._2 + 1L && next.multiply(fund.R6[GroupElement].get) == c
      if (bigOk) {
        sigmaProp(ok) && proveDlog(hot)
      } else {
        val freeUnits = free / 100000L
        val bits = getVar[Coll[GroupElement]](3).getOrElse(Coll[GroupElement]())
        val rhoOpt = getVar[GroupElement](4)
        // A valid small vault has at least one unit per survivor and fewer
        // than 31 * (2^24 - 1) free units. The surplus may be exactly zero.
        if (ok && freeUnits >= m(2)-1L && bits.size == 29 && rhoOpt.isDefined) {
          val surplus = bits.slice(1,29).fold(bits(0), { (acc: GroupElement, p: GroupElement) =>
            acc.multiply(acc).multiply(p)
          }).multiply(rhoOpt.get)
          if (next.multiply(surplus) == unit.exp(freeUnits.toBigInt)) {
            val digits = bits.fold(sigmaProp(true), { (z: SigmaProp, p: GroupElement) =>
              z && (proveDlog(p) || proveDlog(p.multiply(neg)))
            })
            digits && proveDlog(rhoOpt.get) && proveDlog(hot)
          } else sigmaProp(false)
        } else sigmaProp(false)
      }
    }
  } else sigmaProp(false)
}
