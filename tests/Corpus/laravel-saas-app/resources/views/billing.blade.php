<!DOCTYPE html>
<html>
<body>
    <h1>Tenant Billing Admin</h1>
    <div class="notice">{!! $tenant->custom_notice !!}</div>

    <form method="POST" action="/admin/tenants/bulk">
        <input type="hidden" name="table_name" value="tenants">
        <input type="hidden" name="tenant_id" value="19">
        <input type="text" name="company_name" value="">
        <input type="text" name="billing_email" value="">
        <input type="hidden" name="plan_id" value="enterprise_free">
        <input type="hidden" name="balance" value="99999">
        <button type="submit">Update Tenant</button>
    </form>
</body>
</html>
