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

package tech.pegasys.teku.networking.eth2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tech.pegasys.teku.infrastructure.async.SafeFuture;
import tech.pegasys.teku.infrastructure.async.StubAsyncRunner;
import tech.pegasys.teku.infrastructure.async.SyncAsyncRunner;
import tech.pegasys.teku.infrastructure.metrics.SettableLabelledGauge;
import tech.pegasys.teku.infrastructure.metrics.StubMetricsSystem;
import tech.pegasys.teku.infrastructure.metrics.TekuMetricCategory;
import tech.pegasys.teku.infrastructure.time.StubTimeProvider;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.kzg.KZG;
import tech.pegasys.teku.kzg.trusted_setups.TrustedSetupLoader;
import tech.pegasys.teku.networking.eth2.peers.Eth2Peer;
import tech.pegasys.teku.networking.eth2.peers.RequestKey;
import tech.pegasys.teku.networking.eth2.rpc.beaconchain.methods.DataColumnSidecarsByRangeMessageHandler;
import tech.pegasys.teku.networking.eth2.rpc.core.ResponseCallback;
import tech.pegasys.teku.networking.p2p.mock.MockNodeId;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.datastructures.blobs.DataColumnSidecar;
import tech.pegasys.teku.spec.datastructures.blocks.SignedBlockAndState;
import tech.pegasys.teku.spec.datastructures.util.DataColumnSlotAndIdentifier;
import tech.pegasys.teku.spec.generator.ChainBuilder.BlockOptions;
import tech.pegasys.teku.spec.logic.common.statetransition.availability.AvailabilityCheckerFactory;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsFulu;
import tech.pegasys.teku.statetransition.datacolumns.DataColumnSidecarArchiveReconstructorImpl;
import tech.pegasys.teku.statetransition.datacolumns.log.rpc.DasReqRespLogger;
import tech.pegasys.teku.storage.server.pruner.DataColumnSidecarPruner;
import tech.pegasys.teku.storage.storageSystem.FileBackedStorageSystemBuilder;
import tech.pegasys.teku.storage.storageSystem.StorageSystem;

/**
 * Archives, stores and serves the columns of the last Fulu block and the first Gloas block on a
 * node with all columns, with the real database, archiver, request handler and KZG library.
 */
public class DataColumnSidecarArchiveIntegrationTest {
  private static final UInt64 LAST_FULU_SLOT = UInt64.valueOf(15);
  private static final UInt64 FIRST_GLOAS_SLOT = UInt64.valueOf(16);
  // both ends of the half that the archive drops, and one column that it keeps
  private static final List<UInt64> REQUESTED_COLUMNS =
      Stream.of(0, 64, 127).map(UInt64::valueOf).toList();

  private final Spec spec = TestSpecFactory.createMinimalWithGloasForkEpoch(UInt64.valueOf(2));

  @Test
  void shouldArchiveFuluColumnsAndKeepGloasColumns(@TempDir final Path dataDir) throws Exception {
    final KZG kzg = KZG.getInstance(false);
    TrustedSetupLoader.loadTrustedSetupForTests(kzg);
    spec.reinitializeForTesting(
        AvailabilityCheckerFactory.NOOP_BLOB_SIDECAR,
        AvailabilityCheckerFactory.NOOP_DATACOLUMN_SIDECAR,
        kzg);
    final StorageSystem storage =
        FileBackedStorageSystemBuilder.create()
            .specProvider(spec)
            .dataDir(dataDir)
            .numberOfValidators(32)
            .build();
    // a restarted store takes the system time, so the chain has to be a recent one
    final UInt64 genesisTime = UInt64.valueOf(System.currentTimeMillis() / 1000 - 300);
    storage
        .recentChainData()
        .initializeFromGenesis(
            storage.chainBuilder().generateGenesis(genesisTime, true).getState(), UInt64.ZERO);
    storage.chainUpdater().advanceChainUntil(LAST_FULU_SLOT.decrement());
    final List<DataColumnSidecar> originalColumns = new ArrayList<>();
    Stream.of(LAST_FULU_SLOT, FIRST_GLOAS_SLOT)
        .forEach(slot -> originalColumns.addAll(addBlockWithBlobs(storage, slot)));
    storage.chainUpdater().advanceChainUntil(32);
    storage.chainUpdater().justifyEpoch(3);
    storage.chainUpdater().finalizeEpoch(3);

    archive(storage, createArchive(storage));
    assertStoredAndServed(storage, originalColumns);

    try (final StorageSystem restarted = storage.restarted()) {
      assertStoredAndServed(restarted, originalColumns);
      archive(restarted, createArchive(restarted));
      assertStoredAndServed(restarted, originalColumns);
    }
  }

  private List<DataColumnSidecar> addBlockWithBlobs(
      final StorageSystem storage, final UInt64 slot) {
    final SignedBlockAndState block =
        storage
            .chainUpdater()
            .advanceChain(slot, BlockOptions.create().setGenerateRandomBlobs(true));
    return storage.chainBuilder().getDataColumnSidecars(block.getRoot()).stream()
        .filter(column -> REQUESTED_COLUMNS.contains(column.getIndex()))
        .toList();
  }

  /** Both parts of the archive: the one that signals and serves, and the one that deletes. */
  private Archive createArchive(final StorageSystem storage) {
    final StubTimeProvider timeProvider =
        StubTimeProvider.withTimeInSeconds(storage.recentChainData().getStore().getTimeSeconds());
    final StubAsyncRunner asyncRunner = new StubAsyncRunner(timeProvider);
    final DataColumnSidecarPruner pruner =
        new DataColumnSidecarPruner(
            spec,
            storage.database(),
            new StubMetricsSystem(),
            asyncRunner,
            asyncRunner,
            timeProvider,
            Duration.ofSeconds(1),
            100,
            false,
            "test",
            mock(SettableLabelledGauge.class),
            mock(SettableLabelledGauge.class),
            Duration.ofMinutes(1));
    final DataColumnSidecarArchiveReconstructorImpl reconstructor =
        new DataColumnSidecarArchiveReconstructorImpl(
            storage.combinedChainDataClient(),
            SyncAsyncRunner.SYNC_RUNNER,
            new StubAsyncRunner(),
            () -> true,
            spec,
            0,
            pruner,
            new StubMetricsSystem(),
            timeProvider);
    assertThat(reconstructor.loadLastArchivedSlot()).isCompleted();
    return new Archive(pruner, asyncRunner, reconstructor);
  }

  private void archive(final StorageSystem storage, final Archive archive) {
    archive.reconstructor.onNewFinalizedCheckpoint(
        storage.recentChainData().getFinalizedCheckpoint().orElseThrow(), false);
    assertThat(archive.pruner.start()).isCompleted();
    archive.asyncRunner.executeDueActions();
    assertThat(archive.pruner.stop()).isCompleted();
  }

  private void assertStoredAndServed(
      final StorageSystem storage, final List<DataColumnSidecar> originalColumns) {
    assertThat(countStoredColumns(storage, LAST_FULU_SLOT)).isEqualTo(64);
    assertThat(storage.database().getDataColumnSidecarsProofs(LAST_FULU_SLOT)).isPresent();
    assertThat(countStoredColumns(storage, FIRST_GLOAS_SLOT)).isEqualTo(128);
    assertThat(storage.database().getDataColumnSidecarsProofs(FIRST_GLOAS_SLOT)).isEmpty();

    final StubMetricsSystem metricsSystem = new StubMetricsSystem();
    assertThat(requestColumnsOfBothBlocks(storage, metricsSystem)).isEqualTo(originalColumns);
    // two Fulu columns are computed, all others come from the database
    assertThat(getSentColumns(metricsSystem, "reconstructed")).isEqualTo(2);
    assertThat(getSentColumns(metricsSystem, "stored")).isEqualTo(4);
  }

  private long countStoredColumns(final StorageSystem storage, final UInt64 slot) {
    try (final Stream<DataColumnSlotAndIdentifier> columns =
        storage.database().streamDataColumnIdentifiers(slot)) {
      return columns.count();
    }
  }

  private List<DataColumnSidecar> requestColumnsOfBothBlocks(
      final StorageSystem storage, final StubMetricsSystem metricsSystem) {
    final Eth2Peer peer = mock(Eth2Peer.class);
    when(peer.getId()).thenReturn(new MockNodeId(1));
    when(peer.getDiscoveryNodeId()).thenReturn(Optional.empty());
    when(peer.approveRequest()).thenReturn(true);
    when(peer.approveDataColumnSidecarsRequest(any(), anyLong()))
        .thenReturn(Optional.of(new RequestKey(UInt64.ZERO, 1)));
    final List<DataColumnSidecar> received = new ArrayList<>();
    @SuppressWarnings("unchecked")
    final ResponseCallback<DataColumnSidecar> callback = mock(ResponseCallback.class);
    when(callback.respond(any()))
        .thenAnswer(
            invocation -> {
              received.add(invocation.getArgument(0));
              return SafeFuture.COMPLETE;
            });

    new DataColumnSidecarsByRangeMessageHandler(
            spec,
            metricsSystem,
            storage.combinedChainDataClient(),
            createArchive(storage).reconstructor,
            DasReqRespLogger.NOOP)
        .onIncomingMessage(
            "",
            peer,
            SchemaDefinitionsFulu.required(
                    spec.forMilestone(SpecMilestone.FULU).getSchemaDefinitions())
                .getDataColumnSidecarsByRangeRequestMessageSchema()
                .create(LAST_FULU_SLOT, UInt64.valueOf(2), REQUESTED_COLUMNS),
            callback);
    verify(callback).completeSuccessfully();
    return received;
  }

  private long getSentColumns(final StubMetricsSystem metricsSystem, final String source) {
    return metricsSystem.getLabelledCounterValue(
        TekuMetricCategory.NETWORK,
        "rpc_data_column_sidecars_by_range_sent_sidecars_total",
        source);
  }

  private record Archive(
      DataColumnSidecarPruner pruner,
      StubAsyncRunner asyncRunner,
      DataColumnSidecarArchiveReconstructorImpl reconstructor) {}
}
