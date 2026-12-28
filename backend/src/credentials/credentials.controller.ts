import { Body, Controller, Delete, Get, HttpCode, Param, ParseUUIDPipe, Patch, Post } from '@nestjs/common';
import { type AuthUser, CurrentUser, RequirePermission } from '../common/auth.decorators.js';
import { CreateCredentialDto, RotateCredentialDto, ShareAccessDto, ShareCredentialDto, UpdateCredentialDto } from './dto.js';
import { CredentialsService } from './credentials.service.js';

// No permission is needed to use credentials: access comes from holding a key (vault key, org key, or
// a share), which CredentialsService checks per credential. SHARE_CREDENTIALS gates sharing on top.

@Controller('vaults/:vaultId/credentials')
export class VaultCredentialsController {
  constructor(private readonly credentials: CredentialsService) {}

  @Get()
  list(@Param('vaultId', ParseUUIDPipe) vaultId: string, @CurrentUser() user: AuthUser) {
    return this.credentials.listInVault(vaultId, user);
  }

  @Post()
  create(@Param('vaultId', ParseUUIDPipe) vaultId: string, @Body() dto: CreateCredentialDto, @CurrentUser() user: AuthUser) {
    return this.credentials.create(vaultId, dto, user);
  }
}

@Controller('credentials')
export class CredentialsController {
  constructor(private readonly credentials: CredentialsService) {}

  // Fixed paths first, so they are not taken for an :id.
  @Get('shared')
  sharedWithMe(@CurrentUser() user: AuthUser) {
    return this.credentials.listSharedWithMe(user);
  }

  @RequirePermission('SHARE_CREDENTIALS')
  @Get('recipients')
  recipients(@CurrentUser() user: AuthUser) {
    return this.credentials.recipients(user);
  }

  @Get(':id')
  get(@Param('id', ParseUUIDPipe) id: string, @CurrentUser() user: AuthUser) {
    return this.credentials.get(id, user);
  }

  @Patch(':id')
  update(@Param('id', ParseUUIDPipe) id: string, @Body() dto: UpdateCredentialDto, @CurrentUser() user: AuthUser) {
    return this.credentials.update(id, dto, user);
  }

  @Delete(':id')
  @HttpCode(204)
  remove(@Param('id', ParseUUIDPipe) id: string, @CurrentUser() user: AuthUser) {
    return this.credentials.remove(id, user);
  }

  @Post(':id/rotate')
  @HttpCode(200)
  rotate(@Param('id', ParseUUIDPipe) id: string, @Body() dto: RotateCredentialDto, @CurrentUser() user: AuthUser) {
    return this.credentials.rotate(id, dto, user);
  }

  @RequirePermission('SHARE_CREDENTIALS')
  @Get(':id/shares')
  listShares(@Param('id', ParseUUIDPipe) id: string, @CurrentUser() user: AuthUser) {
    return this.credentials.listShares(id, user);
  }

  @RequirePermission('SHARE_CREDENTIALS')
  @Post(':id/shares')
  share(@Param('id', ParseUUIDPipe) id: string, @Body() dto: ShareCredentialDto, @CurrentUser() user: AuthUser) {
    return this.credentials.share(id, dto, user);
  }

  @RequirePermission('SHARE_CREDENTIALS')
  @Patch(':id/shares/:userId')
  changeShare(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('userId', ParseUUIDPipe) userId: string,
    @Body() dto: ShareAccessDto,
    @CurrentUser() user: AuthUser,
  ) {
    return this.credentials.changeShare(id, userId, dto, user);
  }

  @RequirePermission('SHARE_CREDENTIALS')
  @Delete(':id/shares/:userId')
  unshare(@Param('id', ParseUUIDPipe) id: string, @Param('userId', ParseUUIDPipe) userId: string, @CurrentUser() user: AuthUser) {
    return this.credentials.unshare(id, userId, user);
  }
}

@Controller('rotation-tasks')
export class RotationTasksController {
  constructor(private readonly credentials: CredentialsService) {}

  @Get()
  list(@CurrentUser() user: AuthUser) {
    return this.credentials.rotationTasks(user);
  }
}
