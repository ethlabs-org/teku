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

package tech.pegasys.teku.statetransition.forkchoice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tech.pegasys.teku.bls.BLSSignatureVerifier;
import tech.pegasys.teku.infrastructure.async.SafeFuture;
import tech.pegasys.teku.infrastructure.async.StubAsyncRunner;
import tech.pegasys.teku.infrastructure.async.eventthread.InlineEventThread;
import tech.pegasys.teku.infrastructure.async.stream.AsyncStream;
import tech.pegasys.teku.infrastructure.metrics.StubMetricsSystem;
import tech.pegasys.teku.infrastructure.time.StubTimeProvider;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.kzg.KZG;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.datastructures.blobs.DataColumnSidecar;
import tech.pegasys.teku.spec.datastructures.blocks.SignedBlockAndState;
import tech.pegasys.teku.spec.datastructures.forkchoice.ForkChoiceNode;
import tech.pegasys.teku.spec.datastructures.networking.libp2p.rpc.DataColumnsByRootIdentifier;
import tech.pegasys.teku.spec.datastructures.util.DataColumnSlotAndIdentifier;
import tech.pegasys.teku.spec.executionlayer.ExecutionLayerChannelStub;
import tech.pegasys.teku.spec.generator.ChainBuilder.BlockOptions;
import tech.pegasys.teku.spec.logic.common.statetransition.availability.AvailabilityCheckerFactory;
import tech.pegasys.teku.spec.logic.common.statetransition.results.ExecutionPayloadImportResult;
import tech.pegasys.teku.spec.logic.common.util.AsyncBLSSignatureVerifier;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsFulu;
import tech.pegasys.teku.spec.util.DataStructureUtil;
import tech.pegasys.teku.statetransition.blobs.RemoteOrigin;
import tech.pegasys.teku.statetransition.block.BlockImportChannel;
import tech.pegasys.teku.statetransition.datacolumns.CustodyGroupCountManager;
import tech.pegasys.teku.statetransition.datacolumns.DasSamplerBasicImpl;
import tech.pegasys.teku.statetransition.datacolumns.DasSamplerManager;
import tech.pegasys.teku.statetransition.datacolumns.DataColumnSidecarCustody;
import tech.pegasys.teku.statetransition.datacolumns.DataColumnSidecarRecoveringCustodyImpl;
import tech.pegasys.teku.statetransition.datacolumns.db.DataColumnSidecarDbAccessor;
import tech.pegasys.teku.statetransition.datacolumns.retriever.BatchDataColumnsByRootReqResp;
import tech.pegasys.teku.statetransition.datacolumns.retriever.DasPeerCustodyCountSupplier;
import tech.pegasys.teku.statetransition.datacolumns.retriever.DataColumnReqRespBatchingImpl;
import tech.pegasys.teku.statetransition.datacolumns.retriever.SimpleSidecarRetriever;
import tech.pegasys.teku.statetransition.datacolumns.retriever.recovering.SidecarRetriever;
import tech.pegasys.teku.statetransition.forkchoice.fastconfirmation.FastConfirmationTracker;
import tech.pegasys.teku.statetransition.util.DebugDataDumper;
import tech.pegasys.teku.statetransition.validation.BlockBroadcastValidator;
import tech.pegasys.teku.statetransition.validation.DataColumnSidecarGossipValidator;
import tech.pegasys.teku.storage.api.LateBlockReorgPreparationHandler;
import tech.pegasys.teku.storage.client.RecentChainData;
import tech.pegasys.teku.storage.storageSystem.InMemoryStorageSystemBuilder;
import tech.pegasys.teku.storage.storageSystem.StorageSystem;

/**
 * Imports a Gloas payload on a node with all 128 columns, through the real fork choice, sampler,
 * custody and retrievers. Peers, storage of columns and execution client are stubs.
 */
class SupernodePayloadImportTest {
  private static final int COLUMNS = 128;
  private static final int PEERS = 3;

  private final StubTimeProvider timeProvider = StubTimeProvider.withTimeInMillis(0);
  private final StubAsyncRunner asyncRunner = new StubAsyncRunner(timeProvider);
  private final StubMetricsSystem metricsSystem = new StubMetricsSystem();
  private final Spec spec =
      TestSpecFactory.createMinimalGloas(
          builder -> builder.blsSignatureVerifier(BLSSignatureVerifier.NOOP));
  private final DataStructureUtil dataStructureUtil = new DataStructureUtil(spec);
  private final StorageSystem storage =
      InMemoryStorageSystemBuilder.create().specProvider(spec).numberOfValidators(32).build();
  private final RecentChainData recentChainData = storage.recentChainData();
  private final ExecutionLayerChannelStub executionLayer =
      new ExecutionLayerChannelStub(spec, false);
  private final CustodyGroupCountManager custodyGroupCountManager =
      mock(CustodyGroupCountManager.class);
  private final DataColumnSidecarCustody columnStorage = mock(DataColumnSidecarCustody.class);

  @SuppressWarnings("unchecked")
  private final BiConsumer<DataColumnSidecar, RemoteOrigin> columnPublisher =
      mock(BiConsumer.class);

  private ForkChoice forkChoice;
  private DataColumnSidecarRecoveringCustodyImpl custody;
  private SidecarRetriever retriever;
  private DasSamplerBasicImpl sampler;
  private SignedBlockAndState block;
  private boolean peersHaveColumns = false;
  private int requests = 0;

  @BeforeEach
  void setUp() {
    spec.reinitializeForTesting(
        AvailabilityCheckerFactory.NOOP_BLOB_SIDECAR,
        new DasSamplerManager(() -> sampler, spec, recentChainData),
        KZG.DISABLED);
    recentChainData.initializeFromGenesis(
        storage.chainBuilder().generateGenesis().getState(), UInt64.ZERO);
    when(custodyGroupCountManager.getCustodyGroupCount()).thenReturn(COLUMNS);
    when(custodyGroupCountManager.getSamplingColumnIndices())
        .thenReturn(
            IntStream.range(0, COLUMNS)
                .mapToObj(UInt64::valueOf)
                .collect(Collectors.toUnmodifiableSet()));
    when(columnStorage.onNewValidatedDataColumnSidecar(any(), any()))
        .thenReturn(SafeFuture.COMPLETE);

    final InlineEventThread eventThread = new InlineEventThread();
    forkChoice =
        new ForkChoice(
            spec,
            timeProvider,
            eventThread,
            recentChainData,
            mock(ForkChoiceNotifier.class),
            new ForkChoiceStateProvider(eventThread, recentChainData),
            new TickProcessor(spec, recentChainData),
            mock(MergeTransitionBlockValidator.class),
            FastConfirmationTracker.NOOP,
            false,
            LateBlockReorgPreparationHandler.NOOP,
            mock(DebugDataDumper.class),
            metricsSystem,
            AsyncBLSSignatureVerifier.wrap(BLSSignatureVerifier.NOOP));
    custody =
        new DataColumnSidecarRecoveringCustodyImpl(
            columnStorage,
            asyncRunner,
            spec,
            columnPublisher,
            custodyGroupCountManager,
            mock(DataColumnSidecarGossipValidator.class),
            COLUMNS,
            COLUMNS,
            __ -> Duration.ofSeconds(2),
            metricsSystem,
            timeProvider);
    custody.onSyncingStatusChanged(true);
    retriever = createRetriever();
    retriever.start();
    sampler =
        new DasSamplerBasicImpl(
            spec,
            asyncRunner,
            () -> recentChainData.getCurrentSlot().orElseThrow(),
            __ -> Duration.ofSeconds(1),
            custody,
            retriever,
            custodyGroupCountManager,
            recentChainData,
            true,
            metricsSystem,
            COLUMNS,
            mock(BlockImportChannel.class));
  }

  @ParameterizedTest
  @ValueSource(ints = {64, 127})
  void shouldImportPayloadOnlyOnceItsOwnRequestsBringTheLastColumns(final int columnsByGossip) {
    block =
        storage
            .chainBuilder()
            .generateBlockAtSlot(
                1,
                BlockOptions.create()
                    .setKzgCommitments(dataStructureUtil.randomBlobKzgCommitments(1)));
    storage.chainUpdater().setCurrentSlot(UInt64.ONE);
    custody.onSlot(UInt64.ONE);
    assertThat(
            forkChoice.onBlock(
                block.getBlock(), Optional.empty(), BlockBroadcastValidator.NOOP, executionLayer))
        .isCompletedWithValueMatching(result -> result.isSuccessful());
    IntStream.range(0, columnsByGossip).forEach(this::receiveByGossip);
    final SafeFuture<ExecutionPayloadImportResult> payloadImport =
        forkChoice.onExecutionPayloadEnvelope(
            storage.chainBuilder().getExecutionPayload(block.getRoot()).orElseThrow(),
            executionLayer);

    // the recovery timer fires after 2 seconds, and the node asks its peers each second
    runSeconds(5);
    assertThat(requests).isGreaterThan(1);
    assertThat(payloadImport).isNotDone();
    assertThat(isPayloadImported()).isFalse();
    // this is what the payload committee votes on
    assertThat(sampler.isDataAvailable(block.getBlock())).isFalse();
    verify(columnStorage, times(columnsByGossip)).onNewValidatedDataColumnSidecar(any(), any());

    peersHaveColumns = true;
    runSeconds(2);
    assertThat(payloadImport).isCompletedWithValueMatching(result -> result.isSuccessful());
    assertThat(isPayloadImported()).isTrue();
    assertThat(sampler.isDataAvailable(block.getBlock())).isTrue();
    verify(columnStorage, times(COLUMNS)).onNewValidatedDataColumnSidecar(any(), any());
    verifyNoInteractions(columnPublisher);
  }

  /** As the controller passes on a column that comes by gossip. */
  private void receiveByGossip(final int index) {
    final DataColumnSidecar sidecar = column(UInt64.valueOf(index));
    custody.onNewValidatedDataColumnSidecar(sidecar, RemoteOrigin.GOSSIP).finishStackTrace();
    retriever.onNewValidatedSidecar(sidecar, RemoteOrigin.GOSSIP);
    sampler.onNewValidatedDataColumnSidecar(
        DataColumnSlotAndIdentifier.fromDataColumn(sidecar), RemoteOrigin.GOSSIP);
  }

  private DataColumnSidecar column(final UInt64 index) {
    return dataStructureUtil.randomDataColumnSidecar(block.getBlock(), index);
  }

  private boolean isPayloadImported() {
    return recentChainData
        .getForkChoiceStrategy()
        .orElseThrow()
        .contains(ForkChoiceNode.createFull(block.getRoot()));
  }

  private void runSeconds(final int seconds) {
    for (int i = 0; i < seconds; i++) {
      timeProvider.advanceTimeBySeconds(1);
      asyncRunner.executeDueActionsRepeatedly();
    }
  }

  private SidecarRetriever createRetriever() {
    final BatchDataColumnsByRootReqResp peers =
        new BatchDataColumnsByRootReqResp() {
          @Override
          public AsyncStream<DataColumnSidecar> requestDataColumnSidecarsByRoot(
              final UInt256 nodeId, final List<DataColumnsByRootIdentifier> byRootIdentifiers) {
            requests++;
            if (!peersHaveColumns) {
              return AsyncStream.empty();
            }
            return AsyncStream.createUnsafe(
                byRootIdentifiers.stream()
                    .flatMap(id -> id.getColumns().stream())
                    .map(SupernodePayloadImportTest.this::column)
                    .iterator());
          }

          @Override
          public int getCurrentRequestLimit(final UInt256 nodeId) {
            return 1000;
          }
        };
    final SimpleSidecarRetriever simpleRetriever =
        new SimpleSidecarRetriever(
            spec,
            __ -> {},
            DasPeerCustodyCountSupplier.createStub(COLUMNS),
            new DataColumnReqRespBatchingImpl(
                peers,
                SchemaDefinitionsFulu.required(
                        spec.forMilestone(SpecMilestone.GLOAS).getSchemaDefinitions())
                    .getDataColumnsByRootIdentifierSchema(),
                spec),
            asyncRunner,
            timeProvider,
            0.05);
    for (int i = 1; i <= PEERS; i++) {
      simpleRetriever.peerConnected(UInt256.valueOf(i), Optional::empty);
    }
    return new SidecarRetriever(
        simpleRetriever,
        spec,
        mock(DataColumnSidecarDbAccessor.class),
        asyncRunner,
        Duration.ofMinutes(5),
        Duration.ofMinutes(4),
        Duration.ofSeconds(15),
        timeProvider,
        COLUMNS,
        custodyGroupCountManager,
        metricsSystem);
  }
}
