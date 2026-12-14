{
  // Valun V14 (v2 Ironclad): Hardened On-Chain Bitcoin Proof-of-Work Header Relay (Ergo Sigma v6, treeVersion = 3)
  //
  // Hardened against T2-02 (Cross-Epoch Reorg Bricking) & T2-03 (Unauthenticated Reorg MTP Window):
  //   - Each authenticated AvlTree(0x07, keyLen=8, valLen=108) header record stores:
  //       blockHashInternal(32B) || merkleRootInternal(32B) || cumWorkBE(32B) ||
  //       u32be(nTime)(4B) || u32be(nBits)(4B) || u32be(epochStartTime)(4B)   [= 108 bytes]
  //   - T2-02: Cross-epoch reorgs across ANY `2016 * k` difficulty retarget boundary are now 100%
  //     supported by authenticating `forkNBits` and `forkEpochStart` directly from `headersTree`!
  //   - T2-03: Reorg mode (`mode == 1L`) NEVER accepts untrusted caller `forkWin` timestamps (`var #3`).
  //     Instead, all `winLen` (up to 11) timestamps leading up to `forkH` are authenticated directly
  //     from `headersTree.getMany(winKeys, lookupProof)`, AND if `winLen < 11`, non-existence of
  //     `forkH - winLen` is simultaneously proven in the exact same AVL batch lookup so callers can
  //     NEVER drop historical timestamps to weaken Bitcoin MedianTimePast!
  //   - T2-07: Enforces signed BigInt domain bound (`cumWork > 0 && finalWork < 2^255`).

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
  val curNBits     = tipMeta.getOrElse(1, 0L)
  val epochStartT  = tipMeta.getOrElse(2, 0L)

  val hasSucc = OUTPUTS.size > 0
  val succ    = OUTPUTS(0)

  val succCoreOk =
    hasSucc &&
    succ.propositionBytes == SELF.propositionBytes &&
    succ.tokens == SELF.tokens &&
    succ.R8[AvlTree].isDefined

  // Branch 0: Permissionless Storage-Rent Refresh / Top-Up (zero Bitcoin state change)
  val isRefreshOrTopUp =
    hasSelfNft &&
    stateShapeOk &&
    succCoreOk &&
    succ.creationInfo._1 >= HEIGHT - 5 &&
    succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == tipHash &&
    succ.R5[Coll[Long]].getOrElse(Coll[Long]()) == tipMeta &&
    succ.R6[Coll[Long]].getOrElse(Coll[Long]()) == recentTimes &&
    succ.R7[BigInt].getOrElse(0.toBigInt) == cumWork &&
    succ.R8[AvlTree].get == headersTree &&
    (
      succ.value >= SELF.value + minTopUp ||
      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
    )

  // Branch 1 & 2: Append Header Batch (mode = 0) OR Cross-Epoch Authenticated Fork Reorg (mode = 1)
  val headersRaw = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
  val avlPacked  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
  val meta       = getVar[Coll[Long]](2).getOrElse(Coll[Long]())

  val isRelayUpdate = if (!isRefreshOrTopUp && hasSelfNft && stateShapeOk && succCoreOk && succ.value >= SELF.value && headersRaw.size >= 80) {
    val count = headersRaw.size / 80
    val batchShapeOk =
      headersRaw.size % 80 == 0 &&
      count <= 6 &&
      meta.size >= 1

    if (batchShapeOk) {
      val mode     = meta(0)
      val isAppend = mode == 0L && meta.size == 1
      // Reorg mode: meta = Coll(1L, forkH, winLen) where 1 <= winLen <= 11
      val isReorg  = mode == 1L && meta.size == 3 && avlPacked.size >= 4

      val reorgSetup = if (isReorg) {
        val forkH  = meta(1)
        val winLen = meta(2).toInt
        val b0     = avlPacked(0)
        val b1     = avlPacked(1)
        val u0     = if (b0 < 0) b0.toInt + 256 else b0.toInt
        val u1     = if (b1 < 0) b1.toInt + 256 else b1.toInt
        val lookupLen = u0 * 256 + u1
        val validBounds =
          forkH >= 0L &&
          forkH < tipHeight &&
          winLen >= 1 &&
          winLen <= 11 &&
          (forkH - winLen.toLong + 1L) >= 0L &&
          (2 + lookupLen + 2 <= avlPacked.size)

        if (validBounds) {
          val lookupProof = avlPacked.slice(2, 2 + lookupLen)
          val winSlots    = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
          val activeSlots = winSlots.filter({ (k: Int) => k < winLen })
          // Build exact lookup keys: oldest..forkH, plus non-existence check for (forkH - winLen) when winLen < 11!
          val winKeys = activeSlots.map({ (k: Int) =>
            longToByteArray(forkH - (winLen - 1 - k).toLong + 1L)
          })
          val checkOlder = winLen < 11 && forkH >= winLen.toLong
          val allKeys    = if (checkOlder) winKeys ++ Coll(longToByteArray(forkH - winLen.toLong + 1L)) else winKeys
          val lookedUp   = headersTree.getMany(allKeys, lookupProof)

          val winVals = lookedUp.slice(0, winLen)
          val olderAbsentOk = if (checkOlder) !(lookedUp(winLen).isDefined) else true
          val allPresent108 = winVals.forall({ (opt: Option[Coll[Byte]]) =>
            opt.isDefined && opt.get.size == 108
          })

          if (olderAbsentOk && allPresent108) {
            val ancVal = winVals(winLen - 1).get
            val ancHash = ancVal.slice(0, 32)
            val ancWork = byteArrayToBigInt(ancVal.slice(64, 96))

            // Decode authenticated u32be(nBits) at [100..104] and u32be(epochStartTime) at [104..108]
            val nbB0 = if (ancVal(100) < 0) ancVal(100).toLong + 256L else ancVal(100).toLong
            val nbB1 = if (ancVal(101) < 0) ancVal(101).toLong + 256L else ancVal(101).toLong
            val nbB2 = if (ancVal(102) < 0) ancVal(102).toLong + 256L else ancVal(102).toLong
            val nbB3 = if (ancVal(103) < 0) ancVal(103).toLong + 256L else ancVal(103).toLong
            val forkNBits = nbB0 * 16777216L + nbB1 * 65536L + nbB2 * 256L + nbB3

            val epB0 = if (ancVal(104) < 0) ancVal(104).toLong + 256L else ancVal(104).toLong
            val epB1 = if (ancVal(105) < 0) ancVal(105).toLong + 256L else ancVal(105).toLong
            val epB2 = if (ancVal(106) < 0) ancVal(106).toLong + 256L else ancVal(106).toLong
            val epB3 = if (ancVal(107) < 0) ancVal(107).toLong + 256L else ancVal(107).toLong
            val forkEpochStart = epB0 * 16777216L + epB1 * 65536L + epB2 * 256L + epB3

            // Extract 100% AVL-authenticated historical timestamps [96..100] for every block in forkWin!
            val forkWin = winVals.map({ (opt: Option[Coll[Byte]]) =>
              val v = opt.get
              val a0 = if (v(96) < 0) v(96).toLong + 256L else v(96).toLong
              val a1 = if (v(97) < 0) v(97).toLong + 256L else v(97).toLong
              val a2 = if (v(98) < 0) v(98).toLong + 256L else v(98).toLong
              val a3 = if (v(99) < 0) v(99).toLong + 256L else v(99).toLong
              a0 * 16777216L + a1 * 65536L + a2 * 256L + a3
            })

            val workDomOk = ancWork >= 0.toBigInt && ancWork < twoTo255Minus1
            ((workDomOk, ancHash), ((Coll(forkH, forkNBits, forkEpochStart), ancWork), forkWin))
          } else {
            ((false, tipHash), ((Coll(0L, 0L, 0L), 0.toBigInt), recentTimes))
          }
        } else {
          ((false, tipHash), ((Coll(0L, 0L, 0L), 0.toBigInt), recentTimes))
        }
      } else {
        ((isAppend, tipHash), ((Coll(tipHeight, curNBits, epochStartT), cumWork), recentTimes))
      }

      if (reorgSetup._1._1) {
        val revIdx         = Coll(31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0)
        val pos32          = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31)
        val slots          = Coll(0, 1, 2, 3, 4, 5)
        val maxAllowedTime = (CONTEXT.preHeader.timestamp / 1000L) + 10800L

        val initAcc = (
          (true, reorgSetup._1._2),
          (reorgSetup._2._1, (reorgSetup._2._2, Coll[(Coll[Byte], Coll[Byte])]()))
        )

        val res = slots.fold(initAcc, { (st: ((Boolean, Coll[Byte]), ((Coll[Long], BigInt), (Coll[Long], Coll[(Coll[Byte], Coll[Byte])]))), i: Int) =>
          if (!st._1._1 || i >= count) {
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
            val t0       = if (hdr(68) < 0) hdr(68).toLong + 256L else hdr(68).toLong
            val t1       = if (hdr(69) < 0) hdr(69).toLong + 256L else hdr(69).toLong
            val t2       = if (hdr(70) < 0) hdr(70).toLong + 256L else hdr(70).toLong
            val t3       = if (hdr(71) < 0) hdr(71).toLong + 256L else hdr(71).toLong
            val nTime    = t0 + t1 * 256L + t2 * 65536L + t3 * 16777216L

            val nb0      = if (hdr(72) < 0) hdr(72).toLong + 256L else hdr(72).toLong
            val nb1      = if (hdr(73) < 0) hdr(73).toLong + 256L else hdr(73).toLong
            val nb2      = if (hdr(74) < 0) hdr(74).toLong + 256L else hdr(74).toLong
            val nbExp    = if (hdr(75) < 0) hdr(75).toInt + 256 else hdr(75).toInt
            val mant     = nb0 + nb1 * 256L + nb2 * 65536L
            val nBits    = mant + nbExp.toLong * 16777216L

            val nextH    = curH + 1L
            val prevOk   = prevH == curHash
            val mtpOk    = curWin.filter({ (ts: Long) => ts < nTime }).size > (curWin.size / 2)
            val timeOk   = mtpOk && nTime <= maxAllowedTime
            val nBitsShapeOk =
              nb2 < 128L &&
              mant > 0L &&
              nbExp >= 3 &&
              nbExp <= 32

            val isRetarget = (nextH % 2016L) == 0L

            if (prevOk && timeOk && nBitsShapeOk && (isRetarget || nBits == curNB)) {
              val startPos = 32 - nbExp
              val targetBE = pos32.map({ (p: Int) =>
                if (p == startPos) hdr(74)
                else if (p == startPos + 1) hdr(73)
                else if (p == startPos + 2) hdr(72)
                else 0.toByte
              })
              val targetValid = targetBE(0) >= 0.toByte
              val target      = if (targetValid) byteArrayToBigInt(targetBE) else 0.toBigInt

              val retargetOk = if (!isRetarget) {
                true
              } else {
                val prevTime = curWin(curWin.size - 1)
                val rawSpan  = prevTime - curEp
                val clamped  = if (rawSpan < 302400L) 302400L else if (rawSpan > 4838400L) 4838400L else rawSpan
                val oldExp   = (curNB / 16777216L).toInt
                val oldR2    = (curNB / 65536L) % 256L
                val oldR1    = (curNB / 256L) % 256L
                val oldR0    = curNB % 256L
                val oldB2    = (if (oldR2 >= 128L) oldR2 - 256L else oldR2).toByte
                val oldB1    = (if (oldR1 >= 128L) oldR1 - 256L else oldR1).toByte
                val oldB0    = (if (oldR0 >= 128L) oldR0 - 256L else oldR0).toByte
                val oldStart = 32 - oldExp
                val oldBE    = pos32.map({ (p: Int) =>
                  if (p == oldStart) oldB2
                  else if (p == oldStart + 1) oldB1
                  else if (p == oldStart + 2) oldB0
                  else 0.toByte
                })
                val oldTgt   = byteArrayToBigInt(oldBE)
                val calcTgt  = (oldTgt * clamped.toBigInt) / 1209600L.toBigInt
                val expTgt   = if (calcTgt > powLimit) powLimit else calcTgt
                val stepBE   = pos32.map({ (p: Int) => if (p == startPos + 2) 1.toByte else 0.toByte })
                val step     = byteArrayToBigInt(stepBE)
                val canonOk  = (nbExp == 3) || (mant >= 32768L)
                canonOk && target <= expTgt && (expTgt - target) < step
              }

              val hashInt     = sha256(sha256(hdr))
              val hashPosOk   = hashInt(31) >= 0.toByte
              val hashBE      = revIdx.map({ (idx: Int) => hashInt(idx) })
              val hashNum     = if (hashPosOk) byteArrayToBigInt(hashBE) else powLimit + 1.toBigInt

              val powOk       = retargetOk && targetValid && target > 0.toBigInt && target <= powLimit && hashPosOk && hashNum <= target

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
                  val q4      = nextW / twoTo56
                  val w4      = (nextW % twoTo56).toLong
                  val q3      = q4 / twoTo56
                  val w3      = (q4 % twoTo56).toLong
                  val q2      = q3 / twoTo56
                  val w2      = (q3 % twoTo56).toLong
                  val q1      = q2 / twoTo56
                  val w1      = (q2 % twoTo56).toLong
                  val w0      = q1.toLong
                  val work32  =
                    longToByteArray(w0).slice(4, 8) ++
                    longToByteArray(w1).slice(1, 8) ++
                    longToByteArray(w2).slice(1, 8) ++
                    longToByteArray(w3).slice(1, 8) ++
                    longToByteArray(w4).slice(1, 8)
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

        if (finalOk && finalWork > cumWork && finalWork < twoTo255Minus1) {
          val nextTreeOpt = if (isAppend) {
            headersTree.insert(finalOps, avlPacked)
          } else {
            val forkH = meta(1)
            val b0    = avlPacked(0)
            val b1    = avlPacked(1)
            val u0    = if (b0 < 0) b0.toInt + 256 else b0.toInt
            val u1    = if (b1 < 0) b1.toInt + 256 else b1.toInt
            val lLen  = u0 * 256 + u1
            val upOff = 2 + lLen
            val b2    = avlPacked(upOff)
            val b3    = avlPacked(upOff + 1)
            val u2    = if (b2 < 0) b2.toInt + 256 else b2.toInt
            val u3    = if (b3 < 0) b3.toInt + 256 else b3.toInt
            val upLen = u2 * 256 + u3
            val tailOff = upOff + 2 + upLen

            if (tailOff <= avlPacked.size) {
              val upProof   = avlPacked.slice(upOff + 2, tailOff)
              val tailProof = avlPacked.slice(tailOff, avlPacked.size)
              val newTipH   = forkH + count.toLong
              val overlap   = if (tipHeight - forkH < count.toLong) (tipHeight - forkH).toInt else count
              val upOps     = finalOps.slice(0, overlap)
              val inOps     = finalOps.slice(overlap, count)
              val t1Opt     = if (upOps.size > 0) headersTree.update(upOps, upProof) else headersTree.insert(Coll[(Coll[Byte], Coll[Byte])](), Coll[Byte]())
              if (t1Opt.isDefined) {
                if (inOps.size > 0) {
                  t1Opt.get.insert(inOps, tailProof)
                } else if (newTipH < tipHeight) {
                  val orphanCnt = (tipHeight - newTipH).toInt
                  if (orphanCnt <= 6) {
                    val orphanKeys = slots.filter({ (k: Int) => k < orphanCnt }).map({ (k: Int) =>
                      longToByteArray(newTipH + 1L + k.toLong + 1L)
                    })
                    t1Opt.get.remove(orphanKeys, tailProof)
                  } else {
                    headersTree.remove(Coll(Coll[Byte]()), Coll[Byte]())
                  }
                } else {
                  t1Opt
                }
              } else {
                t1Opt
              }
            } else {
              headersTree.remove(Coll(Coll[Byte]()), Coll[Byte]())
            }
          }

          nextTreeOpt.isDefined &&
          succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == finalHash &&
          succ.R5[Coll[Long]].getOrElse(Coll[Long]()) == finalMeta &&
          succ.R6[Coll[Long]].getOrElse(Coll[Long]()) == finalWin &&
          succ.R7[BigInt].getOrElse(0.toBigInt) == finalWork &&
          succ.R8[AvlTree].get == nextTreeOpt.get
        } else {
          false
        }
      } else {
        false
      }
    } else {
      false
    }
  } else {
    false
  }

  sigmaProp(isRefreshOrTopUp || isRelayUpdate)
}
