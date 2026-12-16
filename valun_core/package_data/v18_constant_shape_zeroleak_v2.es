{
  // Experimental V18.2 W2. "zeroleak" is a filename, not a privacy guarantee.
  // Common authenticated origin must check amounts, private IDs, and right holders.
  // R4 two one-use compressed signing points. R5 amount. R6 two salted 32B handles.
  // R7 common [maturity, collateral, floor]. R8 fresh dual destinations.
  // R9 blinded [debtor ID, creditor ID, unique bill + immutable terms].
  // Both old endpoints must validate the next keys, destinations and private receipt.
  val negH = decodePoint(fromBase16("034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val feeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val script = SELF.propositionBytes
  val action = getVar[Byte](0).get
  val rights = SELF.R4[Coll[Byte]].get
  val deb = proveDlog(decodePoint(rights.slice(0,33)))
  val cred = proveDlog(decodePoint(rights.slice(33,66)))
  val info = SELF.R7[Coll[Long]].get
  val dest = SELF.R8[Coll[Byte]].get
  val token = SELF.tokens
  // Fixture token ID for one domain. Replace at authenticated issuance.
  val auth = fromBase16("c8fb0c9437024a308bcefcfca52267c289d538df5a5ed1500634b313a71d0822")
  val k = INPUTS.size - 1

  def range64(pair: (Coll[GroupElement], GroupElement)) = {
    val proof = pair._1
    if (proof.size == 32) {
      val recon = proof.slice(1,32).fold(proof(0), { (a: GroupElement, p: GroupElement) =>
        a.multiply(a).multiply(a.multiply(a)).multiply(p)
      })
      if (recon == pair._2) {
        proof.fold(sigmaProp(true), { (a: SigmaProp, p: GroupElement) =>
          a && (proveDlog(p) || proveDlog(p.multiply(negH)) ||
            proveDlog(p.multiply(negH).multiply(negH)) ||
            proveDlog(p.multiply(negH).multiply(negH).multiply(negH)))
        })
      } else sigmaProp(false)
    } else sigmaProp(false)
  }

  // Require a signed-byte gate at assembly. The sponsor extension is not visible here.
  // Exactly one tokenless sponsor and one fee output. No side outputs or change.
  val feeBox = OUTPUTS(OUTPUTS.size - 1)
  val sponsor = INPUTS(k)
  // Canonical P2PK or a constant 2-of-3 threshold over three DLog leaves.
  val sp = sponsor.propositionBytes
  val validSponsor = if (sp.size == 36) sp.slice(0,3) == fromBase16("0008cd")
    else sp.size == 107 && sp.slice(0,6) == fromBase16("0008980203cd") &&
      sp(39) == -51.toByte && sp(73) == -51.toByte
  val funded = sponsor.tokens.size == 0 && validSponsor &&
    CONTEXT.dataInputs.size == 0 && feeBox.bytesWithoutRef.size <= 115 &&
    feeBox.tokens.size == 0 && blake2b256(feeBox.propositionBytes) == feeHash &&
    feeBox.value == sponsor.value && feeBox.value <= 2000000L
  if (!funded || token != Coll((auth,1L)) || info.size != 3) sigmaProp(false)
  else {
    val maturity = info(0)
    val collateral = info(1)
    val floor = info(2)
    val returnHash = dest.slice(0,32)
    val claimHash = dest.slice(32,64)
    val safe = maturity > 0L && maturity <= 2147481487L && collateral >= 1000000L &&
      floor >= 0L && floor <= 4611686018427387903L &&
      dest.size == 64 && returnHash != claimHash
    if (!safe) sigmaProp(false)
    else if (action == 0.toByte && (k == 4 || k == 8) && OUTPUTS.size == k + 1) {
      val ins = INPUTS.slice(0,k)
      val outs = OUTPUTS.slice(0,k)
      val ids = ins.indices
      val i = getVar[Int](1).get
      val o = outs(i)
      val old = SELF.R9[Coll[GroupElement]].get
      val newTags = o.R4[Coll[Byte]].get
      val bill = o.R6[Coll[Byte]].get
      val ret = o.R8[Coll[Byte]].get
      val shape = ins(i).id == SELF.id &&
        ins.forall({ (b: Box) => b.propositionBytes == script }) &&
        ins(0).R7[Coll[Long]].get == info && maturity > HEIGHT.toLong &&
        floor >= 1000L && SELF.value == collateral &&
        o.value == collateral && o.propositionBytes == script && o.tokens == token &&
        o.R7[Coll[Long]].get == info && old.size == 3 && o.R9[Coll[GroupElement]].get.size == 3 &&
        rights.size == 66 && newTags.size == 66 && bill.size == 64 && ret.size == 64
      if (!shape) sigmaProp(false) else {
        // Ranges indexed by OUTPUT. This index has no ownership meaning.
        val bits = getVar[Coll[GroupElement]](4).get
        val nextD = ins((i+1)%k).R9[Coll[GroupElement]].get(0)
        val local = deb && cred && proveDlog(old(1).multiply(nextD.negate)) &&
          range64((bits,o.R5[GroupElement].get))
        if (i != 0) local else {
          val delta = getVar[GroupElement](2).get
          val picks = getVar[Coll[GroupElement]](3).get
          val floorBits = getVar[Coll[GroupElement]](5).get
          // B=16, K<16. Each digit counts selections. Fixed sum forces a bijection.
          val powers = Coll(1L,16L,256L,4096L,65536L,1048576L,16777216L,268435456L)
          val labels = ids.map({ (j: Int) => negH.exp(powers(j).toBigInt) })
          val sum = ids.fold(negH, { (acc: GroupElement, j: Int) =>
            acc.multiply(picks(j)).multiply(labels(j))
          })
          // Refuse reused signing points, public handles or destination hashes in this batch.
          val all = ins ++ outs
          val tags = all.flatMap({ (b: Box) =>
            val t = b.R4[Coll[Byte]].get
            Coll(t.slice(0,33),t.slice(33,66))
          })
          val marks = all.flatMap({ (b: Box) =>
            val h = b.R6[Coll[Byte]].get
            val r = b.R8[Coll[Byte]].get
            Coll(h.slice(0,32),h.slice(32,64),r.slice(0,32),r.slice(32,64))
          })
          val hidden = all.flatMap({ (b: Box) =>
            b.R9[Coll[GroupElement]].get ++ Coll(b.R5[GroupElement].get)
          })
          val fresh = hidden.indices.forall({ (a: Int) => hidden.indexOf(hidden(a),0) == a }) &&
            tags.indices.forall({ (a: Int) =>
              val tg = tags(a)
              tg(0) != 0.toByte && tags.indexOf(tg,0) == a && decodePoint(tg).getEncoded == tg
            }) &&
            marks.indices.forall({ (a: Int) => marks.indexOf(marks(a),0) == a })
          if (!fresh || picks.size != k || sum != negH) sigmaProp(false) else {
            val matches = ids.fold(sigmaProp(true), { (acc: SigmaProp, a: Int) =>
              val from = ins(a).R9[Coll[GroupElement]].get
              val residual = ins(a).R5[GroupElement].get.multiply(delta.negate)
              acc && ids.fold(sigmaProp(false), { (alt: SigmaProp, j: Int) =>
                val to = outs(j).R9[Coll[GroupElement]].get
                alt || (proveDlog(picks(a).multiply(labels(j))) &&
                  proveDlog(residual.multiply(outs(j).R5[GroupElement].get.negate)) &&
                  proveDlog(from(0).multiply(to(0).negate)) &&
                  proveDlog(from(1).multiply(to(1).negate)) &&
                  proveDlog(from(2).multiply(to(2).negate)))
              })
            })
            local && range64((floorBits,delta.multiply(negH.exp(floor.toBigInt)))) && matches
          }
        }
      }
    } else if (action == 1.toByte && k == 1 && OUTPUTS.size == 2) {
      // Asynchronous close. Zero return requires debtor and opening or cooperation before grace.
      val pay = OUTPUTS(0)
      val target = blake2b256(pay.propositionBytes)
      if (pay.value != SELF.value || pay.tokens.size != 0) sigmaProp(false)
      else if (target == returnHash) {
        if (HEIGHT.toLong - 2160L >= maturity) deb
        else deb && (cred || proveDlog(SELF.R5[GroupElement].get))
      } else if (target == claimHash && HEIGHT.toLong >= maturity) {
        cred && range64((getVar[Coll[GroupElement]](4).get,SELF.R5[GroupElement].get.multiply(negH)))
      } else sigmaProp(false)
    } else sigmaProp(false)
  }
}
