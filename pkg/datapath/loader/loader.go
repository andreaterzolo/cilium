// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loader

import (
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	dpbpf "github.com/cilium/cilium/bpf"
	"github.com/cilium/cilium/pkg/bpf"
	datapathconfig "github.com/cilium/cilium/pkg/datapath/config"
	"github.com/cilium/cilium/pkg/datapath/linux/bigtcp"
	"github.com/cilium/cilium/pkg/datapath/linux/config"
	routeReconciler "github.com/cilium/cilium/pkg/datapath/linux/route/reconciler"
	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
	"github.com/cilium/cilium/pkg/datapath/loader/types"
	"github.com/cilium/cilium/pkg/datapath/prefilter"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/maps/callsmap"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
)

const (
	dirIngress = "ingress"
	dirEgress  = "egress"
)

// loader is a wrapper structure around operations related to compiling,
// loading, and reloading datapath programs.
type loader struct {
	logger *slog.Logger

	registry *registry.MapRegistry

	hostDpInitializedOnce sync.Once
	hostDpInitialized     chan struct{}

	sysctl              sysctl.Sysctl
	prefilter           prefilter.PreFilter
	compilationLock     types.CompilationLock
	configWriter        config.Writer
	nodeConfigNotifier  *datapathconfig.NodeConfigNotifier
	bpfCollectionLoader *bpfCollectionLoader

	// We get the specs once during loader initialization and cache them here.
	cachedEndpointSpec *ebpf.CollectionSpec
	cachedHostSpec     *ebpf.CollectionSpec

	db           *statedb.DB
	devices      statedb.Table[*tables.Device]
	routeManager *routeReconciler.DesiredRouteManager
}

type Params struct {
	cell.In

	MapRegistry        *registry.MapRegistry
	JobGroup           job.Group
	Logger             *slog.Logger
	Sysctl             sysctl.Sysctl
	Prefilter          prefilter.PreFilter
	CompilationLock    types.CompilationLock
	ConfigWriter       config.Writer
	NodeConfigNotifier *datapathconfig.NodeConfigNotifier
	RouteManager       *routeReconciler.DesiredRouteManager
	DB                 *statedb.DB
	Devices            statedb.Table[*tables.Device]
	EPRestorer         promise.Promise[endpointstate.Restorer]
	BIGTCPConfig       bigtcp.Config

	// Force map initialisation before loader.
	bpf.MapGroup
}

func loadEmbeddedSpec(name string) (*ebpf.CollectionSpec, error) {
	objFile, err := dpbpf.Collections.Open(name)
	if err != nil {
		return nil, fmt.Errorf("opening eBPF ELF %s: %w", name, err)
	}
	defer objFile.Close()

	spec, err := ebpf.LoadCollectionSpecFromReader(objFile.(io.ReaderAt))
	if err != nil {
		return nil, fmt.Errorf("loading eBPF ELF %s: %w", name, err)
	}
	return spec, nil
}

// newLoader returns a new loader.
func newLoader(p Params) (*loader, error) {
	cachedEndpointSpec, err := loadEmbeddedSpec(endpointObj)
	if err != nil {
		return nil, err
	}
	cachedHostSpec, err := loadEmbeddedSpec(hostEndpointObj)
	if err != nil {
		return nil, err
	}

	registerRouteInitializer(p)
	collLoader := newBPFCollectionLoader(
		option.Config.EnableDatapathPlugins,
		bpffsPluginsOperationsDir(bpf.CiliumPath()),
	)
	collLoader.runGC(p.Logger, p.JobGroup)
	return &loader{
		logger:              p.Logger,
		registry:            p.MapRegistry,
		sysctl:              p.Sysctl,
		hostDpInitialized:   make(chan struct{}),
		prefilter:           p.Prefilter,
		compilationLock:     p.CompilationLock,
		configWriter:        p.ConfigWriter,
		nodeConfigNotifier:  p.NodeConfigNotifier,
		routeManager:        p.RouteManager,
		bpfCollectionLoader: collLoader,
		cachedEndpointSpec:  cachedEndpointSpec,
		cachedHostSpec:      cachedHostSpec,
		db:                  p.DB,
		devices:             p.Devices,
	}, nil
}

// CallsMapPath gets the BPF Calls Map for the endpoint with the specified ID.
func (l *loader) CallsMapPath(id uint16) string {
	return bpf.LocalMapPath(l.logger, callsmap.MapName, id)
}

// HostDatapathInitialized returns a channel which is closed when the
// host datapath has been loaded for the first time.
func (l *loader) HostDatapathInitialized() <-chan struct{} {
	return l.hostDpInitialized
}
