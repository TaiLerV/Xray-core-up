package router

import (
	"context"
	"runtime"
	"testing"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// domainRules is a rule for each name, which has the name as its tags.
func domainRules(names ...string) *Config {
	config := new(Config)
	for _, name := range names {
		config.Rule = append(config.Rule, &RoutingRule{
			TargetTag: &RoutingRule_Tag{Tag: name},
			RuleTag:   name,
			Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{
				Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: name},
			}}},
		})
	}
	return config
}

// callback is a condition or a DNS client that calls f once when a decision
// that has begun asks it.
type callback struct {
	staticPerformanceDNS
	f func()
}

func (c *callback) call() {
	if f := c.f; f != nil {
		c.f = nil
		f()
	}
}

func (c *callback) Apply(*Context) bool {
	c.call()
	return false
}

func (c *callback) LookupIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	c.call()
	return c.staticPerformanceDNS.LookupIP(ctx, domain, option)
}

// A connection is routed by the rules before a reload or by those after it,
// not by the domain index of one with the rules of the other (docs/FORK.md).
// Here both give each name its own rule, at another place.
func TestReloadRulesDuringADecision(t *testing.T) {
	for _, strategy := range []Config_DomainStrategy{Config_AsIs, Config_IpIfNonMatch, Config_IpOnDemand} {
		t.Run(strategy.String(), func(t *testing.T) {
			ctx := session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
				Target: net.TCPDestination(net.DomainAddress("a.example"), 443),
			}, session.Content{})
			for name, pick := range picks {
				config, after := domainRules("a.example", "b.example", "c.example"), domainRules("c.example", "b.example", "a.example")
				config.DomainStrategy = strategy
				config.Rule = append([]*RoutingRule{{TargetTag: &RoutingRule_Tag{Tag: "hook"}, Networks: []net.Network{net.Network_UDP}}}, config.Rule...)
				router := new(Router)
				common.Must(router.Init(t.Context(), config, &staticPerformanceDNS{}, nil, nil))
				reloaded := false
				router.currentRules()[0].Condition = &callback{f: func() {
					common.Must(router.ReloadRules(after, false))
					reloaded = true
				}}
				if tag, err := pick(router, ctx); err != nil || tag != "a.example" || !reloaded {
					t.Errorf("%s routed a.example to %q, %v, reloaded %v", name, tag, err, reloaded)
				}
			}
		})
	}
}

var picks = map[string]func(*Router, context.Context) (string, error){
	"PickRouteTag": func(r *Router, ctx context.Context) (string, error) {
		tag, _, err := r.PickRouteTag(ctx)
		return tag, err
	},
	"PickRoute": func(r *Router, ctx context.Context) (string, error) {
		route, err := r.PickRoute(ContextFromSession(ctx))
		if err != nil {
			return "", err
		}
		return route.OutboundTag, nil
	},
}

// The second pass of IPIfNonMatch has the rules of the first, also when they
// are replaced while it waits for its lookup.
func TestReloadRulesDuringTheLookup(t *testing.T) {
	ips, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	for name, networks := range map[string][]net.Network{"IP rules": nil, "IP and network rules": {net.Network_TCP}} {
		t.Run(name, func(t *testing.T) {
			config := func(tag string) *Config {
				return &Config{DomainStrategy: Config_IpIfNonMatch, Rule: []*RoutingRule{
					{TargetTag: &RoutingRule_Tag{Tag: tag}, Ip: ips, Networks: networks},
				}}
			}
			ctx := session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
				Target: net.TCPDestination(net.DomainAddress("x.example"), 443),
			}, session.Content{})
			for name, pick := range picks {
				router := new(Router)
				client := &callback{staticPerformanceDNS: staticPerformanceDNS{ips: []net.IP{{192, 0, 2, 1}}}}
				common.Must(router.Init(t.Context(), config("before"), client, nil, nil))
				client.f = func() { common.Must(router.ReloadRules(config("after"), false)) }
				if tag, err := pick(router, ctx); err != nil || tag != "before" || client.f != nil {
					t.Errorf("%s = %q, %v, want the rule before the reload", name, tag, err)
				}
			}
		})
	}
}

// The rules can be replaced while connections are routed (run with -race).
func TestReloadRulesWhileRouting(t *testing.T) {
	first, second := domainRules("a.example", "b.example"), domainRules("b.example", "a.example")
	router := new(Router)
	common.Must(router.Init(t.Context(), first, nil, nil, nil))
	ctx := session.ContextWithConnection(t.Context(), 1, session.Inbound{}, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("a.example"), 443),
	}, session.Content{})
	routed, reloaded := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reloaded)
		<-routed
		for range 5 {
			common.Must(router.ReloadRules(second, false))
			common.Must(router.ReloadRules(first, false))
		}
	}()
	for picks := 0; ; picks++ {
		tag, _, err := router.PickRouteTag(ctx)
		if picks == 0 {
			close(routed)
		}
		if err != nil || tag != "a.example" {
			t.Errorf("a.example was routed to %q, %v", tag, err)
			<-reloaded
			return
		}
		select {
		case <-reloaded:
			return
		default:
			runtime.Gosched()
		}
	}
}

// Only a rule of the target's IP is compared with the IPs that the target's
// domain resolves to: the source and the local address of the connection stay
// what they are.
func TestResolvedTargetIsNotTheSourceOrLocalIP(t *testing.T) {
	ips, err := geodata.ParseIPRules([]string{"192.0.2.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	inbound := session.Inbound{
		Source: net.TCPDestination(net.IPAddress([]byte{198, 51, 100, 1}), 12345),
		Local:  net.TCPDestination(net.IPAddress([]byte{198, 51, 100, 2}), 443),
	}
	ctx := session.ContextWithConnection(t.Context(), 1, inbound, session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("x.example"), 443),
	}, session.Content{})
	for name, rule := range map[string]*RoutingRule{
		"source": {SourceIp: ips},
		"local":  {LocalIp: ips},
	} {
		rule.TargetTag = &RoutingRule_Tag{Tag: name}
		for answers, resolved := range map[string][]net.IP{
			"one IP":  {{192, 0, 2, 1}},
			"two IPs": {{192, 0, 2, 2}, {192, 0, 2, 1}},
		} {
			t.Run(name+"/"+answers, func(t *testing.T) {
				router := new(Router)
				common.Must(router.Init(t.Context(), &Config{
					DomainStrategy: Config_IpIfNonMatch,
					Rule:           []*RoutingRule{rule, {TargetTag: &RoutingRule_Tag{Tag: "target"}, Ip: ips}},
				}, &staticPerformanceDNS{ips: resolved}, nil, nil))
				route, err := router.PickRoute(ContextFromSession(ctx))
				if err != nil || route.OutboundTag != "target" {
					t.Errorf("PickRoute = %v, %v", route, err)
				}
				if tag, _, err := router.PickRouteTag(ctx); err != nil || tag != "target" {
					t.Errorf("PickRouteTag = %q, %v, want the rule of the target as PickRoute", tag, err)
				}
			})
		}
	}
}
