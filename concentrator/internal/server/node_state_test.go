package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestNodeStateRules(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	cases := []struct {
		name    string
		st      store.NodeStatus
		service bool
		want    string
	}{
		{"never probed", store.NodeStatus{}, false, "unknown"},
		{"service", store.NodeStatus{}, true, "up"},
		{"answered TEST", store.NodeStatus{Reach: store.ReachAnswered, ReachCheckedAt: at(time.Minute)}, false, "up"},
		{"link", store.NodeStatus{Reach: store.ReachLink, ReachCheckedAt: at(time.Minute)}, false, "up"},
		{"stale answer", store.NodeStatus{Reach: store.ReachAnswered, ReachCheckedAt: at(time.Hour)}, false, "unknown"},
		{"no answer", store.NodeStatus{Reach: store.ReachNoAnswer, ReachCheckedAt: at(time.Minute), ReachChangedAt: at(time.Hour)}, false, "down"},
		{"APING after no answer", store.NodeStatus{Reach: store.ReachNoAnswer, ReachCheckedAt: at(5 * time.Minute), APINGOK: true, APINGOKAt: at(time.Minute)}, false, "up"},
		{"APING before no answer", store.NodeStatus{Reach: store.ReachNoAnswer, ReachCheckedAt: at(time.Minute), APINGOK: true, APINGOKAt: at(30 * time.Minute)}, false, "down"},
		{"APING only", store.NodeStatus{APINGOK: true, APINGOKAt: at(time.Hour)}, false, "up"},
		{"old APING only", store.NodeStatus{APINGOK: true, APINGOKAt: at(5 * time.Hour)}, false, "unknown"},
		// Not every system runs APINGD: a refusal is an answer, and a
		// failed APING alone never makes a system down.
		{"refused APINGD", store.NodeStatus{APINGCheckedAt: at(time.Minute), APINGReachedAt: at(time.Minute)}, false, "up"},
		{"APING not reached", store.NodeStatus{APINGCheckedAt: at(time.Minute)}, false, "unknown"},
		{"APING not reached, TEST answered", store.NodeStatus{Reach: store.ReachAnswered, ReachCheckedAt: at(time.Minute), APINGCheckedAt: at(time.Minute)}, false, "up"},
		{"refused APINGD after no answer", store.NodeStatus{Reach: store.ReachNoAnswer, ReachCheckedAt: at(5 * time.Minute), APINGReachedAt: at(time.Minute)}, false, "up"},
	}
	for _, c := range cases {
		if got := nodeState(store.Export{Status: c.st}, c.service, now); got.State != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.State, got.Detail, c.want)
		}
	}
}

// The directory and node pages show the status and the system type.
func TestDirectoryShowsNodeStatus(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, cookie, _ := uiUser(t, a, "status-owner@example.com", "user", "owner-password-123")
	if err := a.DB.UpdateProfile(ctx, owner, "statusowner", "", "", "SOLNET", false); err != nil {
		t.Fatal(err)
	}
	router, _, err := a.DB.CreateRouter(ctx, owner, "Lab gateway")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := a.DB.BeginRouterEpoch(ctx, router.ID, "192.0.2.41")
	if err != nil {
		t.Fatal(err)
	}
	if err = a.DB.ReplaceRouterSnapshot(ctx, router.ID, epoch, 1, []store.RouteExport{
		{ID: 1, Generation: 1, Kind: "CP", NetID: "SOLNET", Name: "SNAB"},
		{ID: 2, Generation: 1, Kind: "LU", NetID: "SOLNET", Name: "SNAB", HostingCPNetID: "SOLNET", HostingCPName: "SNAB", LUTypes: []string{"LU 6.2"}},
	}); err != nil {
		t.Fatal(err)
	}
	node := store.NodeName{OwnerID: owner, NetID: "SOLNET", Name: "SNAB"}
	if err := a.DB.RecordNodeReach(ctx, node, store.ReachNoAnswer, 0); err != nil {
		t.Fatal(err)
	}
	dir := joinTags(uiGet(t, a, "/directory", cookie).Body.String())
	if !strings.Contains(dir, `text-bg-danger`) || !strings.Contains(dir, ">Down</span>") {
		t.Fatalf("directory without the down status: %s", dir)
	}
	if err := a.DB.RecordNodeReach(ctx, node, store.ReachAnswered, 700); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.RecordNodeAPING(ctx, node, true, true, "OS/400", 120, ""); err != nil {
		t.Fatal(err)
	}
	dir = joinTags(uiGet(t, a, "/directory", cookie).Body.String())
	if strings.Contains(dir, ">Down</span>") || !strings.Contains(dir, ">Up</span>") || !strings.Contains(dir, ">OS/400</div>") {
		t.Fatalf("directory without the up status and system type: %s", dir)
	}
	// A failed APING keeps the system type and shows why it failed.
	if err := a.DB.RecordNodeAPING(ctx, node, false, true, "", 0, "APING failed: SOLNET.SNAB refused APINGD, sense 084b6031"); err != nil {
		t.Fatal(err)
	}
	page := uiGet(t, a, "/directory/LU/SOLNET/SNAB", cookie).Body.String()
	for _, want := range []string{"System type", "OS/400", "Last APING", "APINGD did not run", "sense 084b6031", "answered an LLC TEST"} {
		if !strings.Contains(page, want) {
			t.Errorf("node page lacks %q", want)
		}
	}
}
