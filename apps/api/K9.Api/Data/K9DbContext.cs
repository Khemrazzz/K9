using K9.Api.Audit;
using K9.Api.Tenancy;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace K9.Api.Data;

public sealed class K9DbContext(DbContextOptions<K9DbContext> options) : DbContext(options)
{
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<User> Users => Set<User>();
    public DbSet<Membership> Memberships => Set<Membership>();
    public DbSet<AuditEventRecord> AuditEvents => Set<AuditEventRecord>();
    public DbSet<AssessmentImport> AssessmentImports => Set<AssessmentImport>();
    public DbSet<FindingObservation> FindingObservations => Set<FindingObservation>();
    public DbSet<Finding> Findings => Set<Finding>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<Organization>(e =>
        {
            e.Property(o => o.Id).ValueGeneratedNever();
            e.Property(o => o.Name).HasMaxLength(200);
        });

        model.Entity<User>(e =>
        {
            e.Property(u => u.Id).ValueGeneratedNever();
            e.Property(u => u.Subject).HasMaxLength(255);
            e.Property(u => u.Email).HasMaxLength(320);
            e.Property(u => u.DisplayName).HasMaxLength(200);
            e.HasIndex(u => u.Subject).IsUnique();
            // Not unique: the identity provider owns email uniqueness. Lookups by email
            // treat duplicates as "not found".
            e.HasIndex(u => u.Email);
        });

        model.Entity<Membership>(e =>
        {
            e.HasKey(m => new { m.OrganizationId, m.UserId });
            e.Property(m => m.Role).HasConversion<string>().HasMaxLength(20);
            e.ToTable(t => t.HasCheckConstraint("ck_memberships_role", "role IN ('Viewer', 'Analyst', 'Admin', 'Owner')"));
            e.HasOne(m => m.Organization).WithMany(o => o.Memberships).HasForeignKey(m => m.OrganizationId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(m => m.User).WithMany().HasForeignKey(m => m.UserId).OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(m => m.UserId);
        });

        // No foreign keys: audit history must outlive the users and organizations it mentions.
        model.Entity<AuditEventRecord>(e =>
        {
            e.ToTable("audit_events", t =>
            {
                t.HasCheckConstraint("ck_audit_events_outcome", "outcome IN ('success', 'denied', 'failure')");
                t.HasCheckConstraint("ck_audit_events_action", "action ~ '^[a-z][a-z_]*(\\.[a-z][a-z_]*)+$'");
                t.HasCheckConstraint("ck_audit_events_details", "details IS NULL OR jsonb_typeof(details) = 'object'");
            });
            e.Property(a => a.Id).UseIdentityAlwaysColumn();
            e.Property(a => a.OccurredAt).HasDefaultValueSql("clock_timestamp()");
            e.Property(a => a.Action).HasMaxLength(64);
            e.Property(a => a.Outcome).HasMaxLength(16);
            e.Property(a => a.ResourceType).HasMaxLength(64);
            e.Property(a => a.ResourceId).HasMaxLength(128);
            e.Property(a => a.CorrelationId).HasMaxLength(64);
            e.Property(a => a.Details).HasColumnType("jsonb");
            e.HasIndex(a => new { a.OrganizationId, a.Id }).IsDescending(false, true);
        });

        model.Entity<AssessmentImport>(e =>
        {
            e.ToTable("assessment_imports");
            e.Property(a => a.Id).ValueGeneratedNever();
            e.Property(a => a.FileSha256).HasMaxLength(64);
            e.Property(a => a.ImportedAt).HasDefaultValueSql("clock_timestamp()");
            e.HasIndex(a => new { a.OrganizationId, a.FileSha256 }).IsUnique();
            e.HasIndex(a => new { a.OrganizationId, a.ImportedAt });
        });

        model.Entity<FindingObservation>(e =>
        {
            e.ToTable("finding_observations");
            e.Property(o => o.Id).UseIdentityAlwaysColumn();
            e.Property(o => o.Result).HasMaxLength(8);
            e.Property(o => o.Provider).HasMaxLength(32);
            e.Property(o => o.AccountUid).HasMaxLength(32);
            e.Property(o => o.CheckId).HasMaxLength(128);
            e.Property(o => o.Location).HasMaxLength(128);
            e.Property(o => o.ResourceUid).HasMaxLength(2048);
            e.Property(o => o.ResourceName).HasMaxLength(1024);
            e.Property(o => o.ResourceType).HasMaxLength(128);
            e.Property(o => o.Title).HasMaxLength(512);
            e.Property(o => o.Severity).HasMaxLength(32);
            e.Property(o => o.StatusDetail).HasMaxLength(4000);
            e.Property(o => o.ProwlerFindingUid).HasMaxLength(1024);
            e.Property(o => o.ProwlerScanId).HasMaxLength(64);
            e.Property(o => o.ProwlerVersion).HasMaxLength(32);
            e.Property(o => o.OcsfVersion).HasMaxLength(32);
            e.Property(o => o.CreatedAt).HasDefaultValueSql("clock_timestamp()");
            e.ToTable(t => t.HasCheckConstraint(
                "ck_finding_observations_result", "result IN ('PASS', 'FAIL', 'MANUAL', 'MUTED')"));
            e.HasIndex(o => new { o.OrganizationId, o.IdentityHash, o.ScanTime }).IsUnique();
            e.HasIndex(o => new { o.OrganizationId, o.Provider, o.AccountUid, o.ScanTime });
            e.HasIndex(o => new { o.OrganizationId, o.ImportId });
        });

        model.Entity<Finding>(e =>
        {
            e.ToTable("findings");
            e.Property(f => f.Id).ValueGeneratedNever();
            e.Property(f => f.Status).HasConversion<string>().HasMaxLength(10);
            e.Property(f => f.Verification).HasMaxLength(32);
            e.Property(f => f.Provider).HasMaxLength(32);
            e.Property(f => f.AccountUid).HasMaxLength(32);
            e.Property(f => f.CheckId).HasMaxLength(128);
            e.Property(f => f.Location).HasMaxLength(128);
            e.Property(f => f.ResourceUid).HasMaxLength(2048);
            e.Property(f => f.ResourceName).HasMaxLength(1024);
            e.Property(f => f.Title).HasMaxLength(512);
            e.Property(f => f.Severity).HasMaxLength(32);
            e.Property(f => f.CreatedAt).HasDefaultValueSql("clock_timestamp()");
            e.Property(f => f.UpdatedAt).HasDefaultValueSql("clock_timestamp()");
            e.ToTable(t => t.HasCheckConstraint("ck_findings_status", "status IN ('Open', 'Fixed')"));
            e.HasIndex(f => new { f.OrganizationId, f.IdentityHash }).IsUnique();
            e.HasIndex(f => new { f.OrganizationId, f.Status });
        });
    }

    public static void Configure(DbContextOptionsBuilder options, string connectionString) =>
        options.UseNpgsql(connectionString).UseSnakeCaseNamingConvention();
}

public static class DataSetup
{
    public static IServiceCollection AddK9Data(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("K9");
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("ConnectionStrings:K9 is not configured. See the README.");
        }

        services.AddScoped<RequestContext>();
        services.AddScoped<TenantContextInterceptor>();
        services.AddDbContext<K9DbContext>((sp, options) =>
        {
            K9DbContext.Configure(options, connectionString);
            options.AddInterceptors(sp.GetRequiredService<TenantContextInterceptor>());
        });
        return services;
    }
}

/// <summary>Applies migrations as the schema-owning role. Invoked with <c>dotnet run -- migrate</c>.</summary>
public static class Migrator
{
    public static async Task<int> RunAsync(IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("K9Migrations");
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            await Console.Error.WriteLineAsync("ConnectionStrings:K9Migrations is not configured. See the README.");
            return 1;
        }

        var options = new DbContextOptionsBuilder<K9DbContext>();
        K9DbContext.Configure(options, connectionString);
        await using var db = new K9DbContext(options.Options);
        await db.Database.MigrateAsync();
        Console.WriteLine("Database is up to date.");
        return 0;
    }
}

/// <summary>Lets <c>dotnet ef migrations add</c> build the model without a running app.</summary>
public sealed class DesignTimeK9DbContextFactory : IDesignTimeDbContextFactory<K9DbContext>
{
    public K9DbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<K9DbContext>();
        K9DbContext.Configure(options, "Host=localhost;Database=k9");
        return new K9DbContext(options.Options);
    }
}
