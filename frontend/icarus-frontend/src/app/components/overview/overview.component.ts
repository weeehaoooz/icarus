import { Component, signal, computed, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { AdminService } from '../../services/admin.service';

// Talos UI
import { TalosCardComponent, TalosCardHeaderComponent, TalosCardBodyComponent } from '@talos-ui/angular/layout';
import { TalosButtonDirective } from '@talos-ui/angular/button';
import { TalosAlertComponent } from '@talos-ui/angular/feedback';
import { TalosTooltipDirective } from '@talos-ui/angular/feedback';
import { TalosStatusTagComponent } from '@talos-ui/angular/data-display';
import {
  TalosMetricTileComponent,
  TalosMetricTileGroupComponent,
  TalosMetricTileIconDirective
} from '@talos-ui/angular/data-display';

@Component({
  selector: 'app-overview',
  imports: [
    RouterLink,
    TalosCardComponent,
    TalosCardHeaderComponent,
    TalosCardBodyComponent,
    TalosButtonDirective,
    TalosAlertComponent,
    TalosTooltipDirective,
    TalosStatusTagComponent,
    TalosMetricTileComponent,
    TalosMetricTileGroupComponent,
    TalosMetricTileIconDirective
  ],
  templateUrl: './overview.component.html',
  styleUrl: './overview.component.scss'
})
export class OverviewComponent implements OnInit {
  private readonly adminService = inject(AdminService);

  readonly totalUsers = signal(0);
  readonly totalClients = signal(0);
  readonly totalRoles = signal(0);

  // Previous-cycle snapshot values (simulated for trend calculation)
  readonly prevUsers = signal(0);
  readonly prevClients = signal(0);
  readonly prevRoles = signal(0);

  // Simulated sparkline history data (last 8 periods)
  readonly usersSparkline = signal<number[]>([]);
  readonly clientsSparkline = signal<number[]>([]);
  readonly rolesSparkline = signal<number[]>([]);

  // Percentage change vs the previous snapshot (null hides the trend)
  readonly usersDelta = computed(() => this.percentChange(this.totalUsers(), this.prevUsers()));
  readonly clientsDelta = computed(() => this.percentChange(this.totalClients(), this.prevClients()));
  readonly rolesDelta = computed(() => this.percentChange(this.totalRoles(), this.prevRoles()));

  ngOnInit(): void {
    this.loadStats();
  }

  loadStats(): void {
    this.adminService.listUsers().subscribe({
      next: (users) => {
        this.totalUsers.set(users.length);
        // Simulate a previous period count (90% of current for demo trend)
        this.prevUsers.set(Math.max(0, Math.floor(users.length * 0.9)));
        this.usersSparkline.set(this.generateSparkline(users.length));
      },
      error: () => {
        this.totalUsers.set(0);
        this.prevUsers.set(0);
      }
    });

    this.adminService.listClients().subscribe({
      next: (clients) => {
        this.totalClients.set(clients.length);
        this.prevClients.set(Math.max(0, Math.floor(clients.length * 0.85)));
        this.clientsSparkline.set(this.generateSparkline(clients.length));
      },
      error: () => {
        this.totalClients.set(0);
        this.prevClients.set(0);
      }
    });

    this.adminService.listRoles().subscribe({
      next: (roles) => {
        this.totalRoles.set(roles.length);
        this.prevRoles.set(Math.max(0, Math.floor(roles.length * 0.95)));
        this.rolesSparkline.set(this.generateSparkline(roles.length));
      },
      error: () => {
        this.totalRoles.set(0);
        this.prevRoles.set(0);
      }
    });
  }

  private percentChange(current: number, previous: number): number | null {
    if (!previous) return null;
    return Math.round(((current - previous) / previous) * 1000) / 10;
  }

  /** Generate a plausible 8-point sparkline history ending at the given total. */
  private generateSparkline(total: number): number[] {
    const points: number[] = [];
    for (let i = 7; i >= 0; i--) {
      const variance = Math.random() * 0.15 - 0.075; // ±7.5%
      points.push(Math.max(0, Math.round(total * (0.7 + (7 - i) * 0.04 + variance))));
    }
    points.push(total);
    return points;
  }
}
