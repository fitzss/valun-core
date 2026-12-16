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

// Offline stateful Ergo 6.0.8 transaction prover & verifier.
// Runtime classpath: unmodified ergo-6.0.8.jar + compiled WarrantySigned classes only.
object WarrantySigned extends App {
  val cfg = ConfigFactory.parseResources("mainnet.conf").withFallback(ConfigFactory.load()).resolve()
  val settings = ErgoSettingsReader.fromConfig(cfg, None)
  val p = settings.launchParameters
  val params = Parameters(p.height, p.parametersTable.updated(Parameters.BlockVersion, 4), p.proposedUpdate)
  val state = ErgoStateContext.empty(settings.chainSettings, params).simplifiedUpcoming()
  val verifier = new ErgoInterpreter(params)
  val policy = settings.nodeSettings

  def run(line: String): Unit = {
    val data = io.circe.parser.parse(line).right.get.hcursor
    val ctx = data.get[ErgoLikeContext]("context")(ErgoTransaction.ergoLikeContextDecoder).right.get
    val keys = data.get[Vector[Vector[String]]]("keys").right.get
    val tx = ctx.spendingTransaction.asInstanceOf[ErgoLikeTransaction]
    val msg = tx.messageToSign

    def context(i: Int, signed: ErgoLikeTransaction) =
      new ErgoLikeContext(
        ctx.lastBlockUtxoRoot,
        ctx.headers,
        ctx.preHeader,
        ctx.dataBoxes,
        ctx.boxesToSpend,
        signed,
        i,
        signed.inputs(i).spendingProof.extension,
        ctx.validationSettings,
        params.maxBlockCost,
        0L,
        3
      )

    def prove(i: Int, c: ErgoLikeContext, customKeys: Vector[String]) = {
      val secrets = customKeys.map(x => DLogProverInput(new java.math.BigInteger(x, 16)))
      val prover = new AppkitProvingInterpreter(Vector.empty, secrets, Vector.empty, params)
      prover.prove(c.self.ergoTree, c, msg)
    }

    // Prove that without the rightful claimant DLog witness (or with a wrong signer),
    // Sidecar Slot 3 rejects spending even when every warrant + predicate check holds.
    val rejectInputOpt = data.get[Option[Int]]("reject_missing_signer").right.get
    if (rejectInputOpt.isDefined) {
      val idx = rejectInputOpt.get
      val c = context(idx, tx)
      val honestProof = prove(idx, c, keys(idx)).get
      require(verifier.verify(c.self.ergoTree, c, honestProof, msg).get._1)
      require(prove(idx, c, Vector.empty).isFailure)
      val wrongKey = data.get[String]("wrong_signer_hex").right.get
      require(prove(idx, c, Vector(wrongKey)).isFailure)
      val emptyProof = new sigma.interpreter.ProverResult(Array.empty[Byte], c.extension)
      require(!verifier.verify(c.self.ergoTree, c, emptyProof, msg).getOrElse((false, 0L))._1)
      println("WARRANTY " + Map(
        "input" -> idx.asJson,
        "unsigned_rejected" -> true.asJson,
        "wrong_signer_rejected" -> true.asJson,
        "honest_control_verified" -> true.asJson
      ).asJson.noSpaces)
      return
    }

    val inputs = tx.inputs.indices.map { i =>
      new Input(ctx.boxesToSpend(i).id, prove(i, context(i, tx), keys(i)).get)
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
    val header = state.copy$default$3.asInstanceOf[org.ergoplatform.modifiers.history.CPreHeader]
    val validationState = state.copy(
      state.copy$default$1,
      state.copy$default$2,
      header.copy(height = ctx.preHeader.height)
    )(settings.chainSettings)
    val total = decoded.statefulValidity(ctx.boxesToSpend, ctx.dataBoxes, validationState, 0L)(verifier).get
    println("WARRANTY " + Map(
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

  scala.io.Source.stdin.getLines().filter(_.trim.nonEmpty).foreach(run)
}
