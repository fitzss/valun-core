{
  // V14 Bitcoin header relay. R4..R8 always describe the canonical chain.
  // R8: height+1 (BE64) -> hash32 | merkleRoot32 | work32 | time4 | bits4 | epoch4.
  // R9: empty/absent or height8 | digest33 | work32 | maxKeyHeight8 | stagedAtHeight4.
  // Only the staged prefix through that height is authoritative. Re-read its
  // work, difficulty, epoch and entire MTP window via authenticated lookups.
  // A fresh challenge starts at canonical R8 and must beat an unexpired stage.

  val powLimit              = byteArrayToBigInt(fromBase16("00000000ffff0000000000000000000000000000000000000000000000000000"))
  val twoTo254              = byteArrayToBigInt(fromBase16("4000000000000000000000000000000000000000000000000000000000000000"))
  val twoTo255Minus1        = byteArrayToBigInt(fromBase16("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"))
  val twoTo56               = byteArrayToBigInt(fromBase16("0100000000000000"))
  val minTopUp              = 100000000L
  val storageRentRefreshAge = 788400

  val isFirstInput = INPUTS(0).id == SELF.id
  val hasSelfNft =
    isFirstInput &&
    SELF.tokens.size == 1 &&
    SELF.tokens(0)._2 == 1L

  val tipHash      = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val tipMeta      = SELF.R5[Coll[Long]].getOrElse(Coll[Long]()) // Coll(tipHeight, currentNBits, epochStartTime)
  val recentTimes  = SELF.R6[Coll[Long]].getOrElse(Coll[Long]()) // up to 11 recent timestamps (oldest -> newest)
  val cumWork      = SELF.R7[BigInt].getOrElse(0.toBigInt)
  val headersTree  = SELF.R8[AvlTree].get

  val stateShapeOk =
    tipHash.size == 32 &&
    tipMeta.size == 3 &&
    recentTimes.size >= 1 &&
    recentTimes.size <= 11 &&
    cumWork >= 0.toBigInt &&
    cumWork < twoTo255Minus1

  val tipHeight    = tipMeta.getOrElse(0, 0L)
  val stage = SELF.R9[Coll[Byte]].getOrElse(Coll[Byte]())
  val stagedWork = if (stage.size == 85) byteArrayToBigInt(stage.slice(41, 73)) else 0.toBigInt
  val stageMaxKeyH = if (stage.size == 85) byteArrayToLong(stage.slice(73, 81)) else 0L
  val stagedAtH = if (stage.size == 85) byteArrayToBigInt(Coll(0.toByte) ++ stage.slice(81, 85)).toLong else 0L
  val stageOk = stage.size == 0 || (stage.size == 85 && stagedWork >= 0.toBigInt && stagedWork < twoTo255Minus1 && stageMaxKeyH >= 0L)

  val hasSucc = OUTPUTS.size > 0
  val succ    = OUTPUTS(0)

  val succCoreOk =
    hasSucc &&
    succ.propositionBytes == SELF.propositionBytes &&
    succ.tokens == SELF.tokens &&
    succ.R8[AvlTree].isDefined

  val outStage = succ.R9[Coll[Byte]].getOrElse(Coll[Byte]())
  val canonicalUnchanged =
    succ.R4[Coll[Byte]].get == tipHash &&
    succ.R5[Coll[Long]].get == tipMeta &&
    succ.R6[Coll[Long]].get == recentTimes &&
    succ.R7[BigInt].get == cumWork &&
    succ.R8[AvlTree].get == headersTree

  val refresh =
    succ.creationInfo._1 >= HEIGHT - 5 &&
    canonicalUnchanged && outStage == stage &&
    (succ.value >= SELF.value + minTopUp || HEIGHT.toLong >= SELF.creationInfo._1.toLong + storageRentRefreshAge.toLong)

  val headersRaw = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
  val avlPacked  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
  val meta       = getVar[Coll[Long]](2).getOrElse(Coll[Long]())
  val count = headersRaw.size / 80
  val core = hasSelfNft && stateShapeOk && stageOk && succCoreOk && succ.value >= SELF.value
  val batch = count >= 1 && count <= 6 && headersRaw.size % 80 == 0 && meta.size >= 1

  val update = if (core && !refresh && batch) {
      // [0] append, [1,H,L] direct reorg, [2,H,L] start/replace, [2,L] extend.
      val mode = meta(0)
      val isAppend = mode == 0L && meta.size == 1
      val resume = mode == 2L && meta.size == 2 && stage.size == 85
      val start = (mode == 1L || mode == 2L) && meta.size == 3
      val challengeStart = mode == 2L && start
      val tree = if (resume) headersTree.updateDigest(stage.slice(8, 41)) else headersTree
      val forkH = if (resume) byteArrayToLong(stage.slice(0, 8)) else meta.getOrElse(1, 0L)
      val winLen = meta(meta.size - 1).toInt
      val u16 = { (p: Int) =>
        byteArrayToBigInt(Coll(0.toByte) ++ avlPacked.slice(p, p + 2)).toInt
      }
      val upOff = 2 + u16(0)
      val tailOff = upOff + 2 + u16(upOff)
      val validBounds =
        (resume || (start && forkH < tipHeight)) &&
        winLen >= 1 && winLen <= 11 && forkH >= winLen.toLong - 1L &&
        tailOff <= avlPacked.size

      val slots = tipHash.indices
      val reorgSetup = if (validBounds) {
          val lookupProof = avlPacked.slice(2, upOff)
          val activeSlots = slots.slice(0, winLen)
          val winKeys = activeSlots.map({ (k: Int) =>
            longToByteArray(forkH - (winLen - 1 - k).toLong + 1L)
          })
          val checkOlder = winLen < 11 && forkH >= winLen.toLong
          val parentKeys = if (checkOlder) winKeys ++ Coll(longToByteArray(forkH - winLen.toLong + 1L)) else winKeys
          // A mode-2 start must diverge at its first header, even with empty R9.
          val allKeys = if (challengeStart) parentKeys ++ Coll(longToByteArray(forkH + 2L)) else parentKeys
          val lookedUp   = tree.getMany(allKeys, lookupProof)
          val diverges = if (challengeStart) {
            val child = lookedUp(parentKeys.size)
            child.isDefined && child.get.size == 108 &&
            child.get.slice(0, 32) != sha256(sha256(headersRaw.slice(0, 80)))
          } else true

          val winVals = lookedUp.slice(0, winLen)
          val olderAbsentOk = if (checkOlder) !(lookedUp(winLen).isDefined) else true
          val allPresent108 = winVals.forall({ (opt: Option[Coll[Byte]]) =>
            opt.isDefined && opt.get.size == 108
          })

          if (olderAbsentOk && allPresent108 && diverges) {
            val ancVal = winVals(winLen - 1).get
            val ancHash = ancVal.slice(0, 32)
            val ancWork = byteArrayToBigInt(ancVal.slice(64, 96))

            val forkNBits = byteArrayToBigInt(Coll(0.toByte) ++ ancVal.slice(100, 104)).toLong
            val forkEpochStart = byteArrayToBigInt(Coll(0.toByte) ++ ancVal.slice(104, 108)).toLong
            val forkWin = winVals.map({ (opt: Option[Coll[Byte]]) =>
              byteArrayToBigInt(Coll(0.toByte) ++ opt.get.slice(96, 100)).toLong
            })
            val workDomOk = ancWork >= 0.toBigInt && ancWork < twoTo255Minus1 && (!resume || ancWork == stagedWork)
            ((workDomOk, ancHash), ((Coll(forkH, forkNBits, forkEpochStart), ancWork), forkWin))
          } else {
            ((false, tipHash), ((tipMeta, cumWork), recentTimes))
          }
      } else {
        ((isAppend, tipHash), ((tipMeta, cumWork), recentTimes))
      }

      if (reorgSetup._1._1) {
        val maxAllowedTime = (CONTEXT.preHeader.timestamp / 1000L) + 7200L
        val zeros = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
        val unit = { (exp: Int) => byteArrayToBigInt(Coll(1.toByte) ++ zeros.slice(0, exp - 3)) }
        val initAcc = (
          (true, reorgSetup._1._2),
          (reorgSetup._2._1, (reorgSetup._2._2, Coll[(Coll[Byte], Coll[Byte])]()))
        )

        val res = slots.slice(0, count).fold(initAcc, { (st: ((Boolean, Coll[Byte]), ((Coll[Long], BigInt), (Coll[Long], Coll[(Coll[Byte], Coll[Byte])]))), i: Int) =>
          if (!st._1._1) {
            st
          } else {
            val curHash   = st._1._2
            val curMeta   = st._2._1._1
            val curWork   = st._2._1._2
            val curWin    = st._2._2._1
            val curOps    = st._2._2._2
            val curH      = curMeta(0)
            val curNB     = curMeta(1)
            val curEp     = curMeta(2)

            val hdr      = headersRaw.slice(i * 80, (i + 1) * 80)
            val prevH    = hdr.slice(4, 36)
            val mRoot    = hdr.slice(36, 68)
            val u32le = { (p: Int) =>
              byteArrayToBigInt(Coll(0.toByte, hdr(p + 3), hdr(p + 2), hdr(p + 1), hdr(p))).toLong
            }
            val nTime = u32le(68)
            val nBits = u32le(72)
            val mant = nBits % 16777216L
            val nbExp = (nBits / 16777216L).toInt

            val nextH    = curH + 1L
            val prevOk   = prevH == curHash
            val mtpOk    = curWin.filter({ (ts: Long) => ts < nTime }).size > (curWin.size / 2)
            val timeOk   = mtpOk && nTime <= maxAllowedTime
            val nBitsShapeOk =
              mant < 8388608L &&
              mant > 0L &&
              nbExp >= 3 &&
              nbExp <= 32

            val isRetarget = (nextH % 2016L) == 0L

            if (prevOk && timeOk && nBitsShapeOk && (isRetarget || nBits == curNB)) {
              val step = unit(nbExp)
              val target = mant.toBigInt * step

              val retargetOk = if (!isRetarget) {
                true
              } else {
                val prevTime = curWin(curWin.size - 1)
                val rawSpan  = prevTime - curEp
                val clamped  = if (rawSpan < 302400L) 302400L else if (rawSpan > 4838400L) 4838400L else rawSpan
                val oldExp   = (curNB / 16777216L).toInt
                val oldTgt = (curNB % 16777216L).toBigInt * unit(oldExp)
                val calcTgt  = (oldTgt * clamped.toBigInt) / 1209600L.toBigInt
                val expTgt   = if (calcTgt > powLimit) powLimit else calcTgt
                val canonOk  = (nbExp == 3) || (mant >= 32768L)
                canonOk && target <= expTgt && (expTgt - target) < step
              }

              val hashInt     = sha256(sha256(hdr))
              val hashPosOk   = hashInt(31) >= 0.toByte
              val hashBE      = slots.map({ (idx: Int) => hashInt(31 - idx) })
              val hashNum     = if (hashPosOk) byteArrayToBigInt(hashBE) else powLimit + 1.toBigInt

              val powOk       = retargetOk && target > 1.toBigInt && target <= powLimit && hashPosOk && hashNum <= target

              if (powOk) {
                val denom   = target + 1.toBigInt
                val q       = twoTo254 / denom
                val r       = twoTo254 % denom
                val work    = q * 4.toBigInt + (r * 4.toBigInt) / denom
                val nextW   = curWork + work
                val workOk  = nextW > curWork && nextW < twoTo255Minus1
                if (workOk) {
                  val nextWin = if (curWin.size == 11) curWin.slice(1, 11) ++ Coll(nTime) else curWin ++ Coll(nTime)
                  val nextEp  = if (isRetarget) nTime else curEp
                  // Four low 56-bit limbs leave at most 31 bits in the high limb.
                  val limbs = slots.slice(0, 4).fold((nextW, Coll[Byte]()), {
                    (a: (BigInt, Coll[Byte]), j: Int) =>
                      (a._1 / twoTo56, longToByteArray((a._1 % twoTo56).toLong).slice(1, 8) ++ a._2)
                  })
                  val work32 = longToByteArray(limbs._1.toLong).slice(4, 8) ++ limbs._2
                  // 108-byte authenticated AVL record: hash32 || merkleRoot32 || work32 || nTime4 || nBits4 || epochStart4
                  val rec108 =
                    hashInt ++ mRoot ++ work32 ++
                    longToByteArray(nTime).slice(4, 8) ++
                    longToByteArray(nBits).slice(4, 8) ++
                    longToByteArray(nextEp).slice(4, 8)
                  val entry = (longToByteArray(nextH + 1L), rec108)
                  ((true, hashInt), ((Coll(nextH, nBits, nextEp), nextW), (nextWin, curOps ++ Coll(entry))))
                } else {
                  ((false, curHash), st._2)
                }
              } else {
                ((false, curHash), st._2)
              }
            } else {
              ((false, curHash), st._2)
            }
          }
        })

        val finalOk   = res._1._1
        val finalHash = res._1._2
        val finalMeta = res._2._1._1
        val finalWork = res._2._1._2
        val finalWin  = res._2._2._1
        val finalOps  = res._2._2._2

        val promote = finalWork > cumWork
        val stageExpired = !resume && stage.size == 85 && HEIGHT.toLong >= stagedAtH + 72L
        if (finalOk && (promote || mode == 2L) &&
            (mode != 2L || stage.size == 0 || finalWork > stagedWork || stageExpired)) {
          val newH = finalMeta(0)
          val refTip = if (resume) stageMaxKeyH else tipHeight
          val overlap = if (isAppend || forkH >= refTip) 0
                        else if (newH <= refTip) count else (refTip - forkH).toInt
          val tail = if (isAppend) avlPacked else avlPacked.slice(tailOff, avlPacked.size)
          val updated = if (overlap == 0) tree else
            tree.update(finalOps.slice(0, overlap), avlPacked.slice(upOff + 2, tailOff)).get
          val nextTree = if (overlap < count) {
            updated.insert(finalOps.slice(overlap, count), tail).get
          } else if (promote && newH < refTip) {
            // Every removed leaf must occur in the proof. Never truncate the key list.
            val keys = tail.indices.slice(0, (refTip - newH).toInt).map({ (k: Int) =>
              longToByteArray(newH + 2L + k.toLong)
            })
            updated.remove(keys, tail).get
          } else updated

          if (promote) {
            succ.R4[Coll[Byte]].get == finalHash &&
            succ.R5[Coll[Long]].get == finalMeta &&
            succ.R6[Coll[Long]].get == finalWin &&
            succ.R7[BigInt].get == finalWork &&
            succ.R8[AvlTree].get == nextTree &&
            outStage == (if (isAppend) stage else Coll[Byte]()) &&
            (newH >= refTip || refTip - newH <= tail.size.toLong)
          } else {
            // The final AVL record already contains the exact fixed-width work.
            val nextMaxKeyH = if (newH > refTip) newH else refTip
            canonicalUnchanged &&
            outStage == longToByteArray(newH) ++ nextTree.digest ++ finalOps(count - 1)._2.slice(64, 96) ++
              longToByteArray(nextMaxKeyH) ++ longToByteArray(HEIGHT.toLong).slice(4, 8)
          }
        } else false
      } else false
  } else false

  sigmaProp(core && (refresh || update))
}
