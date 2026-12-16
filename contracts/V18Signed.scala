import org.ergoplatform._
import org.ergoplatform.settings._
import org.ergoplatform.nodeView.state.ErgoStateContext
import org.ergoplatform.modifiers.mempool.{ErgoTransaction, ErgoTransactionSerializer}
import org.ergoplatform.sdk.AppkitProvingInterpreter
import org.ergoplatform.wallet.interpreter.ErgoInterpreter
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigma.interpreter.ContextExtension
import com.typesafe.config.ConfigFactory
import io.circe.syntax._

// Offline fixtures only. Compile with Scala 2.12.20. The sole runtime dependency
// is the node jar. No node wallet, persistent keys, peers or transaction submission.
object V18Signed extends App {
  val cfg = ConfigFactory.parseResources("mainnet.conf").withFallback(ConfigFactory.load()).resolve()
  val settings = ErgoSettingsReader.fromConfig(cfg, None)
  val p = settings.launchParameters
  // Use the jar's launch limits with Sigma v6 activated in an empty, local state.
  val params = Parameters(p.height, p.parametersTable.updated(Parameters.BlockVersion, 4), p.proposedUpdate)
  val state = ErgoStateContext.empty(settings.chainSettings, params).simplifiedUpcoming()
  val verifier = new ErgoInterpreter(params)
  val policy = settings.nodeSettings
  def codes(obj: AnyRef) = obj.getClass.getMethods.filter(m =>
    m.getParameterCount == 0 && m.getReturnType == java.lang.Byte.TYPE
  ).map(m => m.getName -> (m.invoke(obj).asInstanceOf[Byte] & 255)).toSeq.sortBy(_._1)
  val ops = codes(sigma.serialization.OpCodes)
  val props = codes(sigma.data.SigmaPropCodes)
  println("CODES " + Map("sigma" -> props.toMap.asJson, "opcodes" -> ops.size.asJson,
    "matching" -> (ops ++ props).map(_._1).filter(_.matches("(?i).*(bulletproof|innerproduct).*")).asJson
  ).asJson.noSpaces)

  def run(line: String): Unit = {
    val data = io.circe.parser.parse(line).right.get.hcursor
    val ctx = data.get[ErgoLikeContext]("context")(ErgoTransaction.ergoLikeContextDecoder).right.get
    val keys = data.get[Vector[Vector[String]]]("keys").right.get
    val creditors = data.get[Vector[String]]("creditors").right.get
    val tx = ctx.spendingTransaction.asInstanceOf[ErgoLikeTransaction]
    require(creditors.isEmpty || creditors.length == tx.inputs.length - 1)
    val msg = tx.messageToSign
    def context(i: Int, signed: ErgoLikeTransaction) =
      new ErgoLikeContext(ctx.lastBlockUtxoRoot, ctx.headers, ctx.preHeader, ctx.dataBoxes,
        ctx.boxesToSpend, signed, i, signed.inputs(i).spendingProof.extension,
        ctx.validationSettings, params.maxBlockCost, 0L, 3)
    def prove(i: Int, c: ErgoLikeContext, consent: Option[String]) = {
      val secrets = (keys(i) ++ consent).map(x => DLogProverInput(new java.math.BigInteger(x, 16)))
      val prover = new AppkitProvingInterpreter(Vector.empty, secrets, Vector.empty, params)
      prover.prove(c.self.ergoTree, c, msg)
    }
    // V20 custody controls reduce to the cold key. Check the positive
    // witness on these exact bytes before trying the hot witness alone.
    if (data.get[Option[Boolean]]("reject_hot_only").right.get.contains(true)) {
      val c = context(0, tx)
      val control = data.get[String]("cold_control").right.get
      val coldProof = prove(0, c, Some(control)).get
      require(verifier.verify(c.self.ergoTree, c, coldProof, msg).get._1)
      require(prove(0, c, None).isFailure)
      println("V18 " + Map("hot_only_rejected" -> true.asJson).asJson.noSpaces)
      return
    }
    // Keep every blinding and range witness. Change only this input's signer.
    val rejectConsent = data.get[Option[Int]]("reject_consent").right.get
    if (rejectConsent.isDefined) {
      val i = rejectConsent.get
      val c = context(i, tx)
      val control = prove(i, c, creditors.lift(i)).get
      require(verifier.verify(c.self.ergoTree, c, control, msg).get._1)
      require(prove(i, c, None).isFailure)
      require(prove(i, c, Some(creditors((i + 1) % creditors.length))).isFailure)
      val empty = new sigma.interpreter.ProverResult(Array.empty[Byte], c.extension)
      require(!verifier.verify(c.self.ergoTree, c, empty, msg).getOrElse((false, 0L))._1)
      println("V18 " + Map("input" -> i.asJson, "unsigned_rejected" -> true.asJson,
        "wrong_creditor_rejected" -> true.asJson, "control_verified" -> true.asJson).asJson.noSpaces)
      return
    }
    val reject = data.get[Option[Int]]("reject").right.get
    if (reject.isDefined) {
      val i = reject.get
      val c = context(i, tx)
      // This must reduce to a genuine Sigma statement, not fail a shape check.
      val prop = verifier.fullReduction(c.self.ergoTree, c).value
      require(prop.isInstanceOf[sigma.data.CAND])
      // Sign the honest statement over the SAME bytes. The verifier must
      // reject that proof against the changed statement, independent of
      // the prover's inability to find the missing branch witness.
      val control = data.get[ErgoLikeContext]("control")(ErgoTransaction.ergoLikeContextDecoder).right.get
      val original = context(i, control.spendingTransaction.asInstanceOf[ErgoLikeTransaction])
      val proof = prove(i, original, creditors.lift(i)).get
      require(verifier.verify(original.self.ergoTree, original, proof, msg).get._1)
      val altered = new sigma.interpreter.ProverResult(proof.proof, c.extension)
      require(!verifier.verify(c.self.ergoTree, c, altered, msg).get._1)
      val attempt = prove(i, c, creditors.lift(i))
      require(attempt.isFailure, "invalid witness produced a proof")
      println("V18 " + Map("prover_rejected_input" -> i.asJson,
        "control_proof_rejected" -> true.asJson).asJson.noSpaces)
      return
    }
    val inputs = tx.inputs.indices.map { i =>
      new Input(ctx.boxesToSpend(i).id, prove(i, context(i, tx), creditors.lift(i)).get)
    }
    val signed = ErgoTransaction(inputs, tx.dataInputs, tx.outputCandidates)
    val bytes = ErgoTransactionSerializer.toBytes(signed)
    val decoded = ErgoTransactionSerializer.parseBytes(bytes)
    require(decoded.messageToSign.sameElements(msg))
    decoded.statelessValidity.get
    val reductions = decoded.inputs.indices.map { i =>
      val c = context(i, decoded)
      verifier.fullReduction(c.self.ergoTree, c).cost
    }
    val costs = decoded.inputs.indices.map { i =>
      val c = context(i, decoded)
      val proof = decoded.inputs(i).spendingProof
      val (valid, cost) = verifier.verify(c.self.ergoTree, c, proof, msg).get
      require(valid)
      cost
    }
    // V20 spans multiple synthetic heights, including grace and deferral boundaries.
    val validationState = if (data.get[Option[Boolean]]("v20").right.get.contains(true)) {
      val header = state.copy$default$3.asInstanceOf[org.ergoplatform.modifiers.history.CPreHeader]
      state.copy(state.copy$default$1, state.copy$default$2, header.copy(height = ctx.preHeader.height))(settings.chainSettings)
    } else state
    val total = decoded.statefulValidity(ctx.boxesToSpend, ctx.dataBoxes, validationState, 0L)(verifier).get
    println("V18 " + Map(
      "transaction_bytes" -> bytes.length.asJson,
      "proof_bytes" -> decoded.inputs.map(_.spendingProof.proof.length).asJson,
      "extension_bytes" -> decoded.inputs.map(x => ContextExtension.serializer.toBytes(x.spendingProof.extension).length).asJson,
      "reduction_costs" -> reductions.asJson,
      "verified_costs" -> costs.asJson,
      "stateful_cost" -> total.asJson,
      "max_tx_bytes" -> policy.maxTransactionSize.asJson,
      "max_tx_cost" -> policy.maxTransactionCost.asJson,
      "max_block_bytes" -> params.maxBlockSize.asJson,
      "max_block_cost" -> params.maxBlockCost.asJson
    ).asJson.noSpaces)
  }
  scala.io.Source.stdin.getLines().foreach(run)
}
