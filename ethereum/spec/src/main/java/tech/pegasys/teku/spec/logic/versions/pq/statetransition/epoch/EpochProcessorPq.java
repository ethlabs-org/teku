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

package tech.pegasys.teku.spec.logic.versions.pq.statetransition.epoch;

import static tech.pegasys.teku.spec.constants.PqConstants.VRF_NODE_SIZE;

import it.unimi.dsi.fastutil.ints.IntList;
import java.util.function.Function;
import tech.pegasys.teku.infrastructure.ssz.SszList;
import tech.pegasys.teku.infrastructure.time.TimeProvider;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.config.SpecConfigPq;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.MutableBeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.BeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.MutableBeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.versions.electra.PendingDeposit;
import tech.pegasys.teku.spec.logic.common.statetransition.epoch.RewardAndPenaltyDeltas;
import tech.pegasys.teku.spec.logic.common.statetransition.epoch.RewardsAndPenaltiesCalculator;
import tech.pegasys.teku.spec.logic.common.statetransition.epoch.status.TotalBalances;
import tech.pegasys.teku.spec.logic.common.statetransition.epoch.status.ValidatorStatuses;
import tech.pegasys.teku.spec.logic.common.util.BeaconStateUtil;
import tech.pegasys.teku.spec.logic.common.util.ValidatorsUtil;
import tech.pegasys.teku.spec.logic.versions.gloas.statetransition.epoch.EpochProcessorGloas;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.BeaconStateAccessorsPq;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.BeaconStateMutatorsPq;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.MiscHelpersPq;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsPq;

/**
 * PQ's process_epoch. It extends Gloas's rather than Teku's Heze, whose deposit rule PQ replaces.
 * The attesting sets drive justification, rewards and inactivity through {@link
 * ValidatorStatusFactoryPq}. Pending deposits are late registrations, each creating a validator. PQ
 * has no eth1 data votes and no sync committees.
 */
public class EpochProcessorPq extends EpochProcessorGloas {
  private final SpecConfigPq specConfigPq;
  private final MiscHelpersPq miscHelpersPq;
  private final BeaconStateAccessorsPq beaconStateAccessorsPq;
  private final BeaconStateMutatorsPq beaconStateMutatorsPq;
  private final SchemaDefinitionsPq schemaDefinitionsPq;
  private final AttestingSets attestingSets;

  public EpochProcessorPq(
      final SpecConfigPq specConfig,
      final MiscHelpersPq miscHelpers,
      final BeaconStateAccessorsPq beaconStateAccessors,
      final BeaconStateMutatorsPq beaconStateMutators,
      final ValidatorsUtil validatorsUtil,
      final BeaconStateUtil beaconStateUtil,
      final ValidatorStatusFactoryPq validatorStatusFactory,
      final SchemaDefinitionsPq schemaDefinitions,
      final TimeProvider timeProvider) {
    super(
        specConfig,
        miscHelpers,
        beaconStateAccessors,
        beaconStateMutators,
        validatorsUtil,
        beaconStateUtil,
        validatorStatusFactory,
        schemaDefinitions,
        timeProvider);
    this.specConfigPq = specConfig;
    this.miscHelpersPq = miscHelpers;
    this.beaconStateAccessorsPq = beaconStateAccessors;
    this.beaconStateMutatorsPq = beaconStateMutators;
    this.schemaDefinitionsPq = schemaDefinitions;
    this.attestingSets =
        new AttestingSets(specConfig, miscHelpers, beaconStateAccessors, schemaDefinitions);
  }

  @Override
  public RewardAndPenaltyDeltas getRewardAndPenaltyDeltas(
      final BeaconState state, final ValidatorStatuses validatorStatuses) {
    return createRewardsAndPenaltiesCalculator(state, validatorStatuses).getDeltas();
  }

  @Override
  public RewardAndPenaltyDeltas getRewardAndPenaltyDeltas(
      final BeaconState state,
      final ValidatorStatuses validatorStatuses,
      final Function<RewardsAndPenaltiesCalculator, RewardAndPenaltyDeltas> calculatorFunction) {
    return calculatorFunction.apply(createRewardsAndPenaltiesCalculator(state, validatorStatuses));
  }

  private RewardsAndPenaltiesCalculatorPq createRewardsAndPenaltiesCalculator(
      final BeaconState state, final ValidatorStatuses validatorStatuses) {
    return new RewardsAndPenaltiesCalculatorPq(
        specConfigPq,
        BeaconStatePq.required(state),
        validatorStatuses,
        miscHelpersPq,
        beaconStateAccessorsPq);
  }

  /**
   * Teku's progressive totals count every active validator, not the attesting sets, so PQ keeps
   * none and computes its totals from the statuses.
   */
  @Override
  public void initProgressiveTotalBalancesIfRequired(
      final BeaconState state, final TotalBalances totalBalances) {}

  /** PQ's state has no eth1 data votes. */
  @Override
  public void processEth1DataReset(final MutableBeaconState state) {}

  /** PQ has no sync committees. */
  @Override
  public void processSyncCommitteeUpdates(final MutableBeaconState state) {}

  /** The proposers, the core and the orbit of an epoch are drawn from the same candidates. */
  @Override
  protected void processLookahead(final MutableBeaconState state) {
    final UInt64 epoch = attestingSets.getUpdateEpoch(state);
    final IntList candidates = beaconStateAccessorsPq.getAttestingCandidates(state, epoch);
    updateProposerLookahead(
        state, beaconStateAccessorsPq.getBeaconProposerIndices(state, epoch, candidates));
    attestingSets.processAttestingSetUpdate(MutableBeaconStatePq.required(state), candidates);
  }

  @Override
  public void processAttestingSetUpdate(final MutableBeaconState state) {
    attestingSets.processAttestingSetUpdate(
        MutableBeaconStatePq.required(state),
        beaconStateAccessorsPq.getAttestingCandidates(state, attestingSets.getUpdateEpoch(state)));
  }

  /** process_pending_deposits: each finalized late registration creates a validator. */
  @Override
  public void processPendingDeposits(final MutableBeaconState state) {
    final MutableBeaconStatePq statePq = MutableBeaconStatePq.required(state);
    final UInt64 finalizedSlot =
        miscHelpers.computeStartSlotAtEpoch(statePq.getFinalizedCheckpoint().getEpoch());
    final SszList<PendingDeposit> pendingDeposits = statePq.getPendingDeposits();
    int nextDepositIndex = 0;
    for (final PendingDeposit deposit : pendingDeposits) {
      if (deposit.getSlot().isGreaterThan(finalizedSlot)
          || nextDepositIndex >= specConfigPq.getMaxPendingDepositsPerEpochIzar()) {
        break;
      }
      applyPendingDeposits(state, deposit);
      nextDepositIndex++;
    }
    if (nextDepositIndex > 0) {
      statePq.setPendingDeposits(
          schemaDefinitionsPq
              .getPendingDepositsSchema()
              .createFromElements(
                  pendingDeposits.asList().subList(nextDepositIndex, pendingDeposits.size())));
    }
  }

  /** apply_pending_deposit: creates the validator of a late registration. */
  @Override
  public void applyPendingDeposits(final MutableBeaconState state, final PendingDeposit deposit) {
    beaconStateMutatorsPq.addValidatorToRegistry(
        state,
        MiscHelpersPq.computeRequestXmssPubkey(deposit.getPublicKeyBytes()),
        deposit.getSignatureBytes().slice(0, VRF_NODE_SIZE),
        deposit.getWithdrawalCredentials(),
        deposit.getAmount());
  }
}
