/*
 * Copyright (c) 2026 Consensys Incorporated. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package tech.pegasys.teku.spec.logic.versions.pq.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static tech.pegasys.teku.spec.config.SpecConfig.FAR_FUTURE_EPOCH;
import static tech.pegasys.teku.spec.constants.PqConstants.XMSS_DEPOSIT_PREFIX;

import java.util.List;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.bytes.Bytes48;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tech.pegasys.teku.bls.BLSPublicKey;
import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.SpecVersion;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.constants.WithdrawalPrefixes;
import tech.pegasys.teku.spec.datastructures.execution.versions.electra.ConsolidationRequest;
import tech.pegasys.teku.spec.datastructures.execution.versions.electra.DepositRequest;
import tech.pegasys.teku.spec.datastructures.execution.versions.gloas.BuilderDepositRequest;
import tech.pegasys.teku.spec.datastructures.execution.versions.heze.ValidatorPqRegistrationRequest;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.BeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.versions.electra.PendingDeposit;
import tech.pegasys.teku.spec.datastructures.state.versions.pq.ValidatorPq;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.MiscHelpersPq;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsPq;
import tech.pegasys.teku.spec.util.pq.PqTestGenesis;
import tech.pegasys.teku.spec.util.pq.PqTestKeys;
import tech.pegasys.teku.xmss.XmssPublicKey;

/** Izar's request rules that no vector covers. */
class ExecutionRequestsProcessorPqTest {
  private static final long ETH = 1_000_000_000L;
  // Validators may consolidate from genesis
  private static final Spec SPEC =
      TestSpecFactory.createMinimalPq(builder -> builder.shardCommitteePeriod(UInt64.ZERO));
  private static BeaconStatePq genesis;

  private final SpecVersion izar = SPEC.forMilestone(SpecMilestone.IZAR);
  private final ExecutionRequestsProcessorPq processor =
      (ExecutionRequestsProcessorPq) izar.getExecutionRequestsProcessor().orElseThrow();

  @BeforeAll
  static void createGenesis() {
    genesis = BeaconStatePq.required(PqTestGenesis.createGenesisState(SPEC, 64));
  }

  @Test
  void aConsolidationFillsTheTargetToOneIncrementAboveItsMaximum() {
    // The target's maximum is 32 ETH and its balance 32 ETH
    final BeaconState fits = genesis.updated(state -> state.getBalances().setElement(0, eth(1)));
    final BeaconState overflows =
        genesis.updated(state -> state.getBalances().setElement(0, eth(1).plus(1)));

    final BeaconStatePq post = consolidate(fits);
    assertThat(post.getPendingConsolidations()).hasSize(1);
    assertThat(post.getPendingConsolidations().get(0).getSourceIndex()).isZero();
    assertThat(post.getPendingConsolidations().get(0).getTargetIndex()).isEqualTo(1);
    assertThat(post.getValidators().get(0).getExitEpoch()).isNotEqualTo(FAR_FUTURE_EPOCH);

    assertThat(consolidate(overflows)).isEqualTo(overflows);
    assertThat(consolidate(genesis)).isEqualTo(genesis);
  }

  @Test
  void aConsolidationNeedsNoCompoundingTarget() {
    final BeaconState higherMaximum =
        genesis.updated(
            state -> state.getValidators().update(1, v -> v.withMaxEffectiveBalance(eth(2_048))));

    assertThat(consolidate(higherMaximum).getPendingConsolidations()).hasSize(1);
  }

  // No deposit request is processed after the fork
  @Test
  void depositRequestsAreIgnored() {
    final DepositRequest request =
        SchemaDefinitionsPq.required(izar.getSchemaDefinitions())
            .getDepositRequestSchema()
            .create(
                requestKey(0),
                Bytes32.wrap(
                    Bytes.concatenate(
                        WithdrawalPrefixes.COMPOUNDING_WITHDRAWAL_PREFIX,
                        Bytes.wrap(new byte[11]),
                        PqTestGenesis.getExecutionAddress(0).getWrappedBytes())),
                eth(32),
                BLSSignature.empty(),
                UInt64.ZERO);
    final BeaconState post =
        genesis.updated(state -> processor.processDepositRequests(state, List.of(request)));
    assertThat(post).isEqualTo(genesis);
  }

  // A builder deposit neither creates nor tops up a builder
  @Test
  void builderDepositsAreIgnored() {
    final BeaconStatePq post =
        BeaconStatePq.required(
            genesis.updated(
                state ->
                    processor.processBuilderDepositRequests(
                        state,
                        List.of(
                            builderDeposit(
                                Bytes.concatenate(
                                    XMSS_DEPOSIT_PREFIX,
                                    PqTestKeys.getBuilderPublicKey(1).toBytes())),
                            builderDeposit(
                                PqTestKeys.getBuilderBlsPublicKey(2).toBytesCompressed()),
                            builderDeposit(
                                Bytes.concatenate(XMSS_DEPOSIT_PREFIX, key(0).toBytes()))))));

    assertThat(post.getBuilders()).isEqualTo(genesis.getBuilders());
  }

  @Test
  void aRegistrationIgnoredForItsThresholdLeavesItsKeyFree() {
    final BLSPublicKey blsPubkey = PqTestKeys.getBlsPublicKey(0);
    final BeaconState legacy = withLegacyKey(genesis.getValidators().get(0).getWithdrawableEpoch());
    final Bytes pqData = Bytes.repeat((byte) 0x33, 80);
    // Unset, then below the effective balance, then above it
    final List<ValidatorPqRegistrationRequest> requests =
        List.of(0, 31, 40).stream()
            .map(
                threshold ->
                    SchemaDefinitionsPq.required(izar.getSchemaDefinitions())
                        .getValidatorPqRegistrationRequestSchema()
                        .create(PqTestGenesis.getExecutionAddress(0), blsPubkey, pqData, threshold))
            .toList();
    final BeaconStatePq post =
        BeaconStatePq.required(
            legacy.updated(
                state -> processor.processValidatorPqRegistrationRequests(state, requests)));

    assertThat(post.getBalances().getElement(0)).isEqualTo(UInt64.ZERO);
    assertThat(post.getPendingDeposits()).hasSize(1);
    final PendingDeposit deposit = post.getPendingDeposits().get(0);
    assertThat(deposit.getPublicKeyBytes())
        .isEqualTo(Bytes48.wrap(Bytes.concatenate(XMSS_DEPOSIT_PREFIX, pqData.slice(0, 40))));
    assertThat(deposit.getWithdrawalCredentials().slice(1, 2)).isEqualTo(Bytes.of(40, 0));
    assertThat(deposit.getAmount()).isEqualTo(eth(32));
  }

  @Test
  void aRegistrationIsIgnoredFromTheWithdrawableEpochOn() {
    final BLSPublicKey blsPubkey = PqTestKeys.getBlsPublicKey(0);
    final ValidatorPqRegistrationRequest request =
        SchemaDefinitionsPq.required(izar.getSchemaDefinitions())
            .getValidatorPqRegistrationRequestSchema()
            .create(
                PqTestGenesis.getExecutionAddress(0), blsPubkey, Bytes.repeat((byte) 0x33, 80), 40);
    final BeaconState ignoredAt = withLegacyKey(UInt64.ZERO);
    final BeaconState countedAt = withLegacyKey(UInt64.ONE);

    final BeaconState ignored =
        ignoredAt.updated(
            state -> processor.processValidatorPqRegistrationRequests(state, List.of(request)));
    assertThat(ignored).isEqualTo(ignoredAt);

    final BeaconStatePq counted =
        BeaconStatePq.required(
            countedAt.updated(
                state ->
                    processor.processValidatorPqRegistrationRequests(state, List.of(request))));
    assertThat(counted.getPendingDeposits()).hasSize(1);
    assertThat(counted.getBalances().getElement(0)).isEqualTo(UInt64.ZERO);
  }

  // Genesis, where validator 0 holds the legacy key of its BLS public key
  private BeaconState withLegacyKey(final UInt64 withdrawableEpoch) {
    final BLSPublicKey blsPubkey = PqTestKeys.getBlsPublicKey(0);
    final ValidatorPq validator = (ValidatorPq) genesis.getValidators().get(0);
    final BeaconState withLegacyKey =
        genesis.updated(
            state ->
                state
                    .getValidators()
                    .set(
                        0,
                        new ValidatorPq(
                            0,
                            MiscHelpersPq.computeLegacyXmssPubkey(blsPubkey.toBytesCompressed()),
                            validator.getVrfRoot(),
                            validator.getExecutionAddress(),
                            validator.getMaxEffectiveBalance(),
                            validator.getEffectiveBalance(),
                            false,
                            validator.getActivationEligibilityEpoch(),
                            validator.getActivationEpoch(),
                            validator.getExitEpoch(),
                            withdrawableEpoch)));
    // From its bytes, so that no cache holds the old key
    return SPEC.deserializeBeaconState(withLegacyKey.sszSerialize());
  }

  private BuilderDepositRequest builderDeposit(final Bytes pubkey) {
    return SchemaDefinitionsPq.required(izar.getSchemaDefinitions())
        .getBuilderDepositRequestSchema()
        .create(
            BLSPublicKey.fromBytesCompressed(Bytes48.wrap(pubkey)),
            Bytes32.wrap(
                Bytes.concatenate(
                    WithdrawalPrefixes.BUILDER_WITHDRAWAL_PREFIX,
                    Bytes.wrap(new byte[11]),
                    PqTestGenesis.getBuilderExecutionAddress(1).getWrappedBytes())),
            eth(1),
            BLSSignature.empty());
  }

  private BeaconStatePq consolidate(final BeaconState state) {
    final ConsolidationRequest request =
        SchemaDefinitionsPq.required(izar.getSchemaDefinitions())
            .getConsolidationRequestSchema()
            .create(PqTestGenesis.getExecutionAddress(0), requestKey(0), requestKey(1));
    return BeaconStatePq.required(
        state.updated(
            mutable -> processor.processConsolidationRequests(mutable, List.of(request))));
  }

  private static XmssPublicKey key(final int index) {
    return genesis.getValidators().get(index).getXmssPublicKey();
  }

  private static BLSPublicKey requestKey(final int index) {
    return BLSPublicKey.fromBytesCompressed(
        Bytes48.wrap(Bytes.concatenate(XMSS_DEPOSIT_PREFIX, key(index).toBytes())));
  }

  private static UInt64 eth(final long amount) {
    return UInt64.valueOf(amount * ETH);
  }
}
